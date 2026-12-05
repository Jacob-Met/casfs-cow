//! Single-threaded inode namespace for a private ephemeral mount. Linux performs
//! pathname traversal and permission checks before issuing FUSE callbacks.
use casfs_core::{
    manifest::{EntryKind, Manifest, ManifestXattrs, UserXattrs},
    chunked_generation::{self, ChunkedGeneration},
    pack::fastcdc::ChunkLimits,
    ObjectId, Store,
};
use std::{
    cell::{Cell, OnceCell},
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, DirBuilder, File},
    io,
    os::unix::fs::{DirBuilderExt,MetadataExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

mod extents;
mod file;
mod journal;
mod redo;
mod recipe;
mod read_ahead;
pub use read_ahead::{MountReadAheadStatus, ReadAheadCounters};
mod inode;
mod links;
use links::{Name, ReverseLinks};
mod namespace;
mod snapshot;
mod sparse;
mod xattr;
pub use xattr::check_user_xattr_name;
pub use sparse::seek_extent;

const ROOT: u64 = 1;
const REG: u32 = 0o100000;
const DIR: u32 = 0o040000;
const LNK: u32 = 0o120000;

fn errno(n: i32) -> io::Error {
    io::Error::from_raw_os_error(n)
}

#[derive(Clone, Copy, Debug)]
pub struct Attr {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

fn realtime_ns() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_nanos()).unwrap_or(i64::MAX),
    }
}

// Runtime inode metadata only. The v1 manifest intentionally has no clock fields.
struct Times {
    access: Cell<i64>,
    modified: i64,
    changed: i64,
}

impl Times {
    fn new(ns: i64) -> Self {
        Self {
            access: Cell::new(ns),
            modified: ns,
            changed: ns,
        }
    }

    fn modify(&mut self, now: i64) {
        self.modified = now;
        self.changed = now;
    }

    fn read(&self) {
        let now = realtime_ns();
        let last = self.access.get();
        if last <= self.modified
            || last <= self.changed
            || now.saturating_sub(last) >= 86_400_000_000_000
        {
            self.access.set(now);
        }
    }
}

struct Directory {
    parent: u64,
    names: BTreeMap<Name, u64>,
}

#[derive(Clone, Copy)]
enum Backing {
    Recipe,
    Lower(ObjectId),
    Prefix { donor: ObjectId, length: u16 },
    Upper(Option<ObjectId>),
}

// These identities belong to different wire formats. A normal inode only
// needs one cached identity for its current byte version.
#[derive(Clone, Copy)]
enum Materialized { PrefixObject(ObjectId), ChunkRecipe(ObjectId) }

struct Regular {
    recipe: Option<Box<recipe::RecipeFile>>,
    extents: Option<Box<extents::DirtyExtents>>,
    backing: Backing,
    /// All handles look up this inode, so copy-up switches existing readers too.
    file: Option<File>,
    // A reused object outside the mounted root must keep its inode across GC.
    retained: bool,
    lower_stat: Option<(u64, u64)>,
    // Legacy read_fd needs a complete bounded file. Mounted reads use read_span.
    exact_fd: OnceCell<File>,
    materialized: Cell<Option<Materialized>>,
}

impl Regular {
    fn immutable(backing: Backing, recipe: Option<Box<recipe::RecipeFile>>) -> Self {
        Self {
            backing, recipe, extents: None, file: None, retained: false, lower_stat: None,
            exact_fd: OnceCell::new(), materialized: Cell::new(None),
        }
    }
}

enum Data {
    Dir(Directory),
    File(Regular),
    Link(Vec<u8>),
}

struct Node {
    user_xattrs: Option<Box<UserXattrs>>,
    mode: u32,
    times: Times,
    // Reverse links allow a path-based consumer to find a current name after
    // a directory move or loss of one hard-link alias, without a tree scan.
    links: ReverseLinks,
    lookups: u64,
    opens: u64,
    data: Data,
}

#[derive(Clone, Copy)]
struct Handle {
    ino: u64,
    flags: i32,
}

enum InitialEntry<'a> {
    Directory(u16),
    Whole(u16, ObjectId),
    Recipe(u16, ObjectId),
    Symlink(u16, &'a [u8]),
    Alias(usize),
}

pub struct Overlay {
    read_ahead: Option<Box<read_ahead::MountReaders>>,
    chunk_limits: Option<ChunkLimits>,
    store: Store,
    donors: HashSet<ObjectId>,
    upper: PathBuf,
    nodes: HashMap<u64, Node>,
    handles: HashMap<u64, Handle>,
    next_ino: u64,
    next_handle: u64,
    frozen: bool,
    journal: Option<journal::Journal>,
    // Private scan only: subsequent valid edits can target an inode whose last
    // binding disappeared while its original process still had an open handle.
    replay_orphans: Option<Vec<u64>>,
}

/// Counts in the reachable namespace after typed journal replay and orphan cleanup.
/// Each entry is a name, including aliases. Only `inodes` includes the root.
/// Regular bytes count each distinct inode once, even for equal-content files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalViewCounts {
    pub entries: u64,
    pub directory_entries: u64,
    pub regular_entries: u64,
    pub symlink_entries: u64,
    pub inodes: u64,
    pub regular_inodes: u64,
    pub symlink_inodes: u64,
    pub alias_entries: u64,
    pub logical_regular_bytes: u64,
}

impl Overlay {
    pub(super) fn begin_replay(&mut self) -> io::Result<()> {
        if self.replay_orphans.is_some() || self.journal.is_some() {
            return Err(io::Error::other("journal replay already active"));
        }
        self.replay_orphans = Some(Vec::new());
        Ok(())
    }

    /// All records have applied. Remove privately retained objects before the
    /// resumed view becomes live or consumes its WAL's compatible EOF suffix.
    pub(super) fn finish_replay(&mut self) -> io::Result<()> {
        let orphans = self.replay_orphans.take()
            .ok_or_else(|| io::Error::other("journal replay is not active"))?;
        for ino in orphans {
            let node = self.node(ino)?;
            if ino == ROOT || !matches!(node.data, Data::File(_)) || !node.links.is_empty()
                || node.opens != 0 || node.lookups != 0
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid replay orphan"));
            }
            // On error, the unpublished view still owns the current node and
            // all remaining staged paths. Overlay::drop will retry cleanup.
            self.remove_payload(ino)?;
            self.nodes.remove(&ino);
        }
        Ok(())
    }

    /// Count open descriptions, including handles retained after unlink.
    pub fn open_counts(&self) -> crate::lifecycle::OpenCounts {
        let mut counts = crate::lifecycle::OpenCounts::default();
        for handle in self.handles.values() {
            match &self.nodes[&handle.ino].data {
                Data::Dir(_) => counts.directories += 1,
                Data::File(_) if handle.flags & file::ACCMODE != 0 => counts.writable += 1,
                Data::File(_) => counts.read_only += 1,
                Data::Link(_) => unreachable!("symlinks do not have open handles"),
            }
        }
        counts
    }

    /// Caller owns and pins an empty private tmpfs upper for this lifetime.
    /// Preserve the supplied path, including an anchored /proc/self/fd/N.
    pub fn new(store: Store, manifest: &Manifest, upper: &Path) -> io::Result<Self> {
        let entries = manifest.entries().iter().map(|entry| {
            let kind = match &entry.kind {
                EntryKind::Directory { mode } => InitialEntry::Directory(*mode),
                EntryKind::Regular { mode, id } => InitialEntry::Whole(*mode, *id),
                EntryKind::Symlink { mode,target } => InitialEntry::Symlink(*mode,target),
                EntryKind::Alias { primary } => InitialEntry::Alias(*primary),
            };
            (entry.path.as_slice(), kind)
        });
        Self::from_rows(store, upper, manifest.root_mode(), entries, manifest.xattr_table(), None)
    }

    /// Build the namespace without opening any file chunks or creating whole-file objects.
    pub fn from_chunked_generation(store: Store, generation: &ChunkedGeneration, upper: &Path,
                                   limits: ChunkLimits) -> io::Result<Self> {
        if store.origin_enabled() && !store.bounded_origin_enabled() {
            return Err(errno(95));
        }
        let entries = generation.entries().map(|entry| {
            let kind = match entry.kind {
                chunked_generation::Kind::Directory { mode } => InitialEntry::Directory(mode),
                chunked_generation::Kind::Regular { mode, recipe } => InitialEntry::Recipe(mode, recipe),
                chunked_generation::Kind::Symlink { mode,target } => InitialEntry::Symlink(mode,target),
                chunked_generation::Kind::Alias { primary } => InitialEntry::Alias(primary),
            };
            (entry.path, kind)
        });
        Self::from_rows(store, upper, generation.root_mode(), entries, generation.xattr_table(), Some(limits))
    }

    fn from_rows<'a>(store: Store, upper: &Path, root_mode: u16,
                     entries: impl ExactSizeIterator<Item=(&'a [u8],InitialEntry<'a>)>,
                     attrs: &ManifestXattrs, chunk_limits: Option<ChunkLimits>) -> io::Result<Self> {
        if fs::read_dir(upper)?.next().transpose()?.is_some() {
            return Err(errno(39));
        }
        let block_size = upper.metadata()?.blksize().max(512);
        let data = upper.join(".casfs-data");
        DirBuilder::new().mode(0o700).create(&data)?;
        let mut view = Self {
            read_ahead: None,
            chunk_limits,
            store,
            donors: HashSet::new(),
            upper: data,
            nodes: HashMap::new(),
            handles: HashMap::new(),
            next_ino: ROOT,
            next_handle: 1,
            frozen: false,
            journal: None,
            replay_orphans: None,
        };
        view.allocate_at(
            root_mode as u32,
            0,
            Data::Dir(Directory {
                parent: ROOT,
                names: BTreeMap::new(),
            }),
        )?;
        let mut indices = Vec::with_capacity(entries.len());
        let mut recipes = HashMap::new();
        for (path, kind) in entries {
            let (parent, name) = view.parent(path)?;
            let ino = match kind {
                InitialEntry::Directory(mode) => view.allocate_at(mode as u32, 0,
                    Data::Dir(Directory { parent, names: BTreeMap::new() }))?,
                InitialEntry::Whole(mode,id) | InitialEntry::Recipe(mode,id) => {
                    let (backing, recipe) = if matches!(kind, InitialEntry::Recipe(..)) {
                        let metadata = recipes.entry(id).or_insert_with(|| std::sync::Arc::new(
                            recipe::RecipeMetadata::new(id, chunk_limits.unwrap())
                        ));
                        (Backing::Recipe, Some(Box::new(recipe::RecipeFile::new(metadata.clone(), block_size))))
                    } else {
                        if view.donors.len() < 4096 { view.donors.insert(id); }
                        (Backing::Lower(id), None)
                    };
                    view.allocate_at(mode as u32, 0, Data::File(Regular::immutable(backing, recipe)))?
                }
                InitialEntry::Symlink(mode,target) => view.allocate_at(mode as u32, 0, Data::Link(target.to_vec()))?,
                InitialEntry::Alias(primary) => *indices.get(primary).ok_or_else(|| errno(22))?,
            };
            view.attach(parent, name, ino);
            indices.push(ino);
        }
        // The manifest stores attributes only on the root and primary bindings.
        // Resolve each row once; aliases and unlinked handles refer to the inode.
        for (path, attrs) in attrs {
            let ino = view.resolve(path)?;
            view.nodes.get_mut(&ino).unwrap().user_xattrs = Some(Box::new(attrs.clone()));
        }
        Ok(view)
    }

    fn allocate(&mut self, mode: u32, data: Data) -> io::Result<u64> {
        self.allocate_at(mode, realtime_ns(), data)
    }

    fn allocate_at(&mut self, mode: u32, ns: i64, data: Data) -> io::Result<u64> {
        let ino = self.next_ino;
        self.next_ino = ino.checked_add(1).ok_or_else(|| errno(75))?;
        self.nodes.insert(
            ino,
            Node {
                user_xattrs: None,
                mode: mode & 0o7777,
                times: Times::new(ns),
                links: ReverseLinks::default(),
                lookups: 0,
                opens: 0,
                data,
            },
        );
        Ok(ino)
    }

    fn payload(&self, ino: u64) -> PathBuf {
        self.upper.join(format!("inode-{ino:016x}"))
    }

    fn by_handle(&self, h: u64) -> io::Result<Handle> {
        self.handles.get(&h).copied().ok_or_else(|| errno(9))
    }

    fn find(&self, path: &[u8], h: Option<u64>) -> io::Result<u64> {
        match h {
            Some(h) => Ok(self.by_handle(h)?.ino),
            None => self.resolve(path),
        }
    }

    pub fn getattr(&mut self, path: &[u8], h: Option<u64>) -> io::Result<Attr> {
        let ino = self.find(path, h)?;
        self.inode_attr(ino)
    }

    pub fn inode_attr(&mut self, ino: u64) -> io::Result<Attr> {
        let node = self.node(ino)?;
        let mode = node.mode;
        let names = node.links.len() as u64;
        let (atime_ns, mtime_ns, ctime_ns) = (
            node.times.access.get(),
            node.times.modified,
            node.times.changed,
        );
        let (kind, nlink, size, blocks) = match &node.data {
            Data::Dir(d) => {
                let subdirs = d
                    .names
                    .values()
                    .filter(|&&id| matches!(self.nodes[&id].data, Data::Dir(_)))
                    .count();
                let links = if ino != ROOT && names == 0 {
                    0
                } else {
                    2 + subdirs as u64
                };
                (DIR, links, 0, 0)
            }
            Data::Link(s) => (LNK, names, s.len() as u64, 0),
            Data::File(_) => {
                let (size, blocks) = self.file_stat(ino)?;
                (REG, names, size, blocks)
            }
        };
        Ok(Attr {
            ino,
            mode: kind | mode,
            nlink,
            size,
            blocks,
            atime_ns,
            mtime_ns,
            ctime_ns,
        })
    }

    pub fn chmod(&mut self, path: &[u8], mode: u32, h: Option<u64>) -> io::Result<()> {
        let ino = self.find(path, h)?;
        self.chmod_ino(ino, mode)
    }

    pub fn chmod_ino(&mut self, ino: u64, mode: u32) -> io::Result<()> {
        if self.journal.is_some() {
            return self.setattr_ino(ino, None, Some(mode), 0, None, None);
        }
        self.ensure_mutable()?;
        let n = self.nodes.get_mut(&ino).ok_or_else(|| errno(116))?;
        if matches!(n.data, Data::Link(_)) {
            return Err(errno(95));
        }
        n.mode = mode & 0o7777;
        n.times.changed = realtime_ns();
        Ok(())
    }

    pub fn set_times_ino(
        &mut self,
        ino: u64,
        atime_ns: Option<i64>,
        mtime_ns: Option<i64>,
    ) -> io::Result<()> {
        if self.journal.is_some() {
            return self.setattr_ino(ino, None, None, 0, atime_ns, mtime_ns);
        }
        self.ensure_mutable()?;
        let n = self.nodes.get_mut(&ino).ok_or_else(|| errno(116))?;
        if let Some(value) = atime_ns {
            n.times.access.set(value);
        }
        if let Some(value) = mtime_ns {
            n.times.modified = value;
        }
        if atime_ns.is_some() || mtime_ns.is_some() {
            n.times.changed = realtime_ns();
        }
        Ok(())
    }
}

impl Drop for Overlay {
    fn drop(&mut self) {
        for (&ino, n) in &self.nodes {
            if matches!(
                &n.data,
                Data::File(Regular {
                    backing: Backing::Upper(_),
                    ..
                })
            ) {
                let _ = fs::remove_file(self.payload(ino));
            }
        }
        let _ = fs::remove_dir(&self.upper);
    }
}
