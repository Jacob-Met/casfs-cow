//! Inode and handle state for one serial, read-only paged mount. A directory's
//! children occupy a contiguous range of inode numbers in authenticated name
//! order. Reserving the range requires one integer, regardless of row count.
use casfs_cli::overlay::Attr;
use super::paged_source::{Binding, Descriptor, Directory, Kind, Metadata, Source};
use casfs_core::{manifest::UserXattrs, paged::PagedTree, ObjectId};
use std::{collections::HashMap, fs::File, io, num::NonZeroUsize};

const ROOT: u64 = 1;
const LEAF_ROWS: usize = 128;
const EIO: i32 = 5;
const EBADF: i32 = 9;
const ESTALE: i32 = 116;
const EOVERFLOW: i32 = 75;

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

fn increment(value: u64) -> io::Result<u64> {
    value.checked_add(1).ok_or_else(|| errno(EOVERFLOW))
}

struct Node {
    parent: u64,
    data: Metadata,
    lookups: u64,
    handles: u64,
    // A live child may receive a ".." lookup after its parent's FORGET.
    children: u64,
}

impl Node {
    fn directory(&self) -> io::Result<&Directory> {
        match &self.data.kind {
            Kind::Directory(directory) => Ok(directory),
            _ => Err(errno(20)),
        }
    }

    fn attr(&self, ino: u64) -> Attr {
        let (file_type, nlink, size) = match &self.data.kind {
            Kind::Directory(d) => (0o040000, 2 + d.subdirectories(), 0),
            Kind::FlatFile { len, .. } | Kind::Recipe { len, .. } => (0o100000, self.data.links, *len),
            Kind::Symlink { len, .. } => (0o120000, 1, u64::from(*len)),
        };
        Attr {
            ino,
            mode: file_type | u32::from(self.data.mode),
            nlink,
            size,
            // Synthetic logical blocks. Paged metadata carries no measured backing allocation.
            blocks: if file_type == 0o100000 { size.div_ceil(512) } else { 0 },
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
        }
    }
}

struct OpenFile {
    ino: u64,
    descriptor: Descriptor,
    len: u64,
}

pub struct PagedLower<'s> {
    tree: Source<'s>,
    groups: HashMap<ObjectId, u64>,
    pub(super) plus: crate::plus::Counters,
    nodes: HashMap<u64, Node>,
    // Keys are directory *bindings*, not page digests. Equal-content siblings
    // therefore have distinct children. Keep bases across FORGET/relookup;
    // empty directories and ordinary readdir entries need no mapping.
    child_bases: HashMap<u64, u64>,
    next_ino: u64,
    next_handle: u64,
    files: HashMap<u64, OpenFile>,
    directories: HashMap<u64, u64>,
}

impl<'s> PagedLower<'s> {
    pub fn new(tree: PagedTree<'s>) -> io::Result<Self> {
        Self::from_source(Source::Flat(tree))
    }

    pub(super) fn from_source(tree: Source<'s>) -> io::Result<Self> {
        let root = Node {
            parent: ROOT,
            data: tree.root(),
            lookups: 0,
            handles: 0,
            children: 0,
        };
        let mut lower = Self {
            tree,
            groups: HashMap::new(),
            plus: crate::plus::Counters::default(),
            nodes: HashMap::from([(ROOT, root)]),
            child_bases: HashMap::new(),
            next_ino: ROOT + 1,
            next_handle: 1,
            files: HashMap::new(),
            directories: HashMap::new(),
        };
        lower.reserve_children(ROOT)?;
        Ok(lower)
    }

    fn node(&self, ino: u64) -> io::Result<&Node> {
        self.nodes.get(&ino).ok_or_else(|| errno(ESTALE))
    }

    fn node_mut(&mut self, ino: u64) -> io::Result<&mut Node> {
        self.nodes.get_mut(&ino).ok_or_else(|| errno(ESTALE))
    }

    fn reserve_children(&mut self, ino: u64) -> io::Result<u64> {
        let count = self.node(ino)?.directory()?.entries();
        if count == 0 {
            return Ok(0);
        }
        if let Some(&base) = self.child_bases.get(&ino) {
            return Ok(base);
        }
        self.check_identity_capacity()?;
        let base = self.next_ino;
        self.next_ino = base.checked_add(count).ok_or_else(|| errno(EOVERFLOW))?;
        self.child_bases.insert(ino, base);
        Ok(base)
    }

    fn check_identity_capacity(&self) -> io::Result<()> {
        if self.tree.limits().is_some_and(|l| self.groups.len() + self.child_bases.len() >= l.identity_records) {
            return Err(errno(28));
        }
        Ok(())
    }

    fn child_ino(&mut self, parent: u64, rank: u64, binding: &Binding) -> io::Result<u64> {
        if let Binding::Group(id) = binding {
            if let Some(&ino) = self.groups.get(id) { return Ok(ino); }
            self.check_identity_capacity()?;
            let ino = self.next_ino;
            self.next_ino = increment(ino)?;
            self.groups.insert(*id, ino);
            Ok(ino)
        } else {
            Ok(self.reserve_children(parent)? + rank)
        }
    }

    pub fn attrs(&self, ino: u64) -> io::Result<UserXattrs> {
        self.tree.attrs(self.node(ino)?.data.attrs).map_err(|_| errno(EIO))
    }

    pub fn inode_attr(&self, ino: u64) -> io::Result<Attr> {
        Ok(self.node(ino)?.attr(ino))
    }

    pub fn lookup(&mut self, parent: u64, name: &[u8]) -> io::Result<Attr> {
        let directory = self.node(parent)?.directory()?;
        let ino = match name {
            b"." => parent,
            b".." => self.node(parent)?.parent,
            name => {
                if name.len() > 255 {
                    return Err(errno(36));
                }
                if name.is_empty() || name.contains(&0) || name.contains(&b'/') {
                    return Err(errno(22));
                }
                let (rank, entry) = self.tree.lookup(directory, name)
                    .map_err(|_| errno(EIO))?.ok_or_else(|| errno(2))?;
                if rank >= directory.entries() {
                    return Err(errno(EIO));
                }
                let ino = self.child_ino(parent, rank, &entry.binding)?;
                self.install_child(parent, ino, entry.binding)?;
                ino
            }
        };
        let node = self.node_mut(ino)?;
        if ino != ROOT {
            node.lookups = increment(node.lookups)?;
        }
        Ok(node.attr(ino))
    }

    fn install_child(&mut self, parent: u64, ino: u64, binding: Binding) -> io::Result<()> {
        if !self.nodes.contains_key(&ino) {
            if self.tree.limits().is_some_and(|l| self.nodes.len() >= l.live_nodes) {
                return Err(errno(28));
            }
            let data = self.tree.resolve(binding).map_err(|_| errno(EIO))?;
            let p = self.node_mut(parent)?;
            p.children = increment(p.children)?;
            self.nodes.insert(ino, Node { parent, data, lookups: 0, handles: 0, children: 0 });
        }
        Ok(())
    }

    pub(super) fn fill_plus(&mut self, parent: u64, handle: u64, offset: u64,
                            page: &mut crate::plus::Page) -> io::Result<()> {
        if self.directories.get(&handle) != Some(&parent) { return Err(errno(EBADF)); }
        let node = self.node(parent)?;
        let grandparent = node.parent;
        let directory = node.directory()?.clone();
        for (name, ino, cookie) in [(c".", parent, 1), (c"..", grandparent, 2)] {
            if offset < cookie {
                if !page.fits(name)? { return Ok(()); }
                page.add(name, ino, cookie, Some(self.inode_attr(ino)?), false)?;
            }
        }
        let start = offset.saturating_sub(2);
        let batch = self.tree.rows(&directory, start, NonZeroUsize::new(LEAF_ROWS).unwrap())
            .map_err(|_| errno(EIO))?;
        for (i, entry) in batch.into_iter().enumerate() {
            let rank = start.checked_add(i as u64).ok_or_else(|| errno(EIO))?;
            if rank >= directory.entries() { return Err(errno(EIO)); }
            let name = std::ffi::CString::new(entry.name).map_err(|_| errno(EIO))?;
            if !page.fits(&name)? { break; }
            let ino = self.child_ino(parent, rank, &entry.binding)?;
            self.install_child(parent, ino, entry.binding)?;
            let node = self.node_mut(ino)?;
            node.lookups = increment(node.lookups)?;
            page.add(&name, ino, rank + 3, Some(node.attr(ino)), true)?;
        }
        Ok(())
    }

    pub fn forget(&mut self, ino: u64, count: u64) -> io::Result<()> {
        if ino == ROOT {
            return Ok(());
        }
        let node = self.node_mut(ino)?;
        node.lookups = node.lookups.checked_sub(count).ok_or_else(|| errno(22))?;
        self.evict_unreferenced(ino);
        Ok(())
    }

    // Drop both the node and its hold on its parent. A long forgotten path
    // can be released by one final close, so do this iteratively.
    fn evict_unreferenced(&mut self, mut ino: u64) {
        while ino != ROOT {
            let node = &self.nodes[&ino];
            if node.lookups != 0 || node.handles != 0 || node.children != 0 {
                break;
            }
            let parent = node.parent;
            self.nodes.remove(&ino);
            self.nodes.get_mut(&parent).expect("live child pins parent").children -= 1;
            ino = parent;
        }
    }

    fn pin(&mut self, ino: u64) -> io::Result<u64> {
        if self.tree.limits().is_some_and(|l| self.files.len() + self.directories.len() >= l.open_handles) {
            return Err(errno(24));
        }
        let handle = self.next_handle;
        let next = increment(handle)?;
        let node = self.node_mut(ino)?;
        node.handles = increment(node.handles)?;
        self.next_handle = next;
        Ok(handle)
    }

    fn unpin(&mut self, ino: u64) {
        self.nodes.get_mut(&ino).expect("live handle pins inode").handles -= 1;
        self.evict_unreferenced(ino);
    }

    pub fn open_ino(&mut self, ino: u64, flags: i32) -> io::Result<u64> {
        // O_ACCMODE, O_TRUNC and __O_TMPFILE (Linux).
        if flags & (3 | 0o1000 | 0o20000000) != 0 {
            return Err(errno(30));
        }
        let handle = self.pin(ino)?;
        let kind = &self.nodes[&ino].data.kind;
        let (descriptor, len) = match self.tree.open(kind) {
            Ok(file) => file,
            Err(e) => { self.unpin(ino); return Err(e); }
        };
        self.files.insert(handle, OpenFile { ino, descriptor, len });
        Ok(handle)
    }

    pub fn read_span(&self, handle: u64, offset: u64, count: usize) -> io::Result<(File, u64, usize)> {
        let file = self.files.get(&handle).ok_or_else(|| errno(EBADF))?;
        let available = file.len.saturating_sub(offset).min(count as u64) as usize;
        self.tree.span(&file.descriptor, offset, available)
    }

    pub fn seek_extent(&self, handle: u64, offset: i64, whence: i32) -> io::Result<i64> {
        let file = self.files.get(&handle).ok_or_else(|| errno(EBADF))?;
        match &file.descriptor {
            Descriptor::File(fd) => casfs_cli::overlay::seek_extent(fd, file.len, offset, whence),
            Descriptor::Recipe(_) if offset < 0 || !matches!(whence, 3 | 4) => Err(errno(22)),
            Descriptor::Recipe(_) if offset as u64 >= file.len => Err(errno(6)),
            Descriptor::Recipe(_) if whence == 3 => Ok(offset),
            Descriptor::Recipe(_) => i64::try_from(file.len).map_err(|_| errno(EOVERFLOW)),
        }
    }

    pub fn release(&mut self, handle: u64) -> io::Result<()> {
        let file = self.files.remove(&handle).ok_or_else(|| errno(EBADF))?;
        self.tree.close(file.descriptor);
        self.unpin(file.ino);
        Ok(())
    }

    pub fn sync(&self, handle: u64, _data_only: bool) -> io::Result<()> {
        self.files.get(&handle).map(|_| ()).ok_or_else(|| errno(EBADF))
    }

    pub fn readlink_ino(&self, ino: u64) -> io::Result<Vec<u8>> {
        match self.node(ino)?.data.kind {
            Kind::Symlink { target, len } =>
                self.tree.symlink(target, len).map_err(|_| errno(EIO)),
            _ => Err(errno(22)),
        }
    }

    pub fn opendir(&mut self, ino: u64) -> io::Result<u64> {
        self.reserve_children(ino)?;
        let handle = self.pin(ino)?;
        self.directories.insert(handle, ino);
        Ok(handle)
    }

    /// Ordinary READDIR returns inode numbers without granting lookup references.
    /// Reply with at most one authenticated leaf. Each accepted entry's next
    /// cookie resumes at the following row even if the filler rejected a suffix.
    pub fn readdir(&mut self, handle: u64, offset: u64, mut fill: impl FnMut(&[u8], u64, u64) -> bool) -> io::Result<()> {
        let &ino = self.directories.get(&handle).ok_or_else(|| errno(EBADF))?;
        let node = self.node(ino)?;
        let mut emitted = false;
        let mut emit = |name: &[u8], child: u64, next: u64| -> io::Result<bool> {
            let accepted = fill(name, child, next);
            if !accepted && !emitted {
                // An empty successful reply would incorrectly signal EOF.
                return Err(errno(22));
            }
            emitted |= accepted;
            Ok(accepted)
        };
        if offset == 0 && !emit(b".", ino, 1)? {
            return Ok(());
        }
        if offset <= 1 && !emit(b"..", node.parent, 2)? {
            return Ok(());
        }
        let dir = node.directory()?.clone();
        let start = offset.saturating_sub(2);
        let limit = NonZeroUsize::new(LEAF_ROWS).expect("positive leaf capacity");
        let batch = self.tree.rows(&dir, start, limit).map_err(|_| errno(EIO))?;
        for (i, entry) in batch.iter().enumerate() {
            let rank = start.checked_add(i as u64).ok_or_else(|| errno(EIO))?;
            if rank >= dir.entries() {
                return Err(errno(EIO));
            }
            let child = self.child_ino(ino, rank, &entry.binding)?;
            if !emit(&entry.name, child, rank + 3)? {
                break;
            }
        }
        Ok(())
    }

    pub fn closedir(&mut self, handle: u64) -> io::Result<()> {
        let ino = self.directories.remove(&handle).ok_or_else(|| errno(EBADF))?;
        self.unpin(ino);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use casfs_core::{paged::{store_directory, store_root, DirRef, PagedKind, PageReadLimits, PagedEntry}, ObjectId, Store};
    use std::{fs, os::unix::fs::FileExt, path::PathBuf, sync::atomic::{AtomicU64, Ordering}};

    struct Fixture { path: PathBuf, store: Store }

    impl Fixture {
        fn new() -> Self {
            static SERIAL: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "casfs-lower-{}-{}", std::process::id(), SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            let store = Store::open(&path).unwrap();
            Self { path, store }
        }
        fn lower(&self, dir: &DirRef) -> PagedLower<'_> {
            let id = store_root(&self.store, 0o755, dir).unwrap();
            let tree = PagedTree::open_local(&self.store, id, PageReadLimits::default()).unwrap();
            PagedLower::new(tree).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) { fs::remove_dir_all(&self.path).unwrap(); }
    }

    fn entry(name: &[u8], kind: PagedKind) -> io::Result<PagedEntry> {
        let mode = if matches!(kind, PagedKind::Symlink { .. }) { 0o777 } else { 0o750 };
        Ok(PagedEntry { name: name.to_vec(), mode, kind })
    }

    #[test]
    fn resume_across_leaves_without_remembering_children() {
        let f = Fixture::new();
        let object = ObjectId::of(b"absent");
        let name = |rank: u64| {
            let mut raw = format!("{rank:03}").into_bytes();
            raw.push(0xff);
            raw
        };
        let root = store_directory(&f.store, (0..259).map(|rank|
            entry(&name(rank), PagedKind::File { object, len: 513 })
        )).unwrap();
        let mut lower = f.lower(&root);
        let h = lower.opendir(ROOT).unwrap();
        for offset in [0,1,2,130] {
            assert_eq!(lower.readdir(h, offset, |_, _, _| false).unwrap_err().raw_os_error(), Some(22));
        }
        let mut rows = Vec::new();
        let mut offset = 0;
        loop {
            let before = rows.len();
            lower.readdir(h, offset, |name, ino, next| {
                if rows.len() - before == 13 { return false; }
                rows.push((name.to_vec(), ino, next));
                true
            }).unwrap();
            if before == rows.len() { break; }
            offset = rows.last().unwrap().2;
        }
        assert_eq!(rows.len(), 261);
        assert_eq!(rows[0], (b".".to_vec(), ROOT, 1));
        assert_eq!(rows[1], (b"..".to_vec(), ROOT, 2));
        assert_eq!(lower.nodes.len(), 1);
        assert_eq!(lower.child_bases.len(), 1);
        for (rank, row) in rows[2..].iter().enumerate() {
            let rank = rank as u64;
            assert_eq!(row, &(name(rank), rank + 2, rank + 3));
        }
        for rank in [0,127,128,258] {
            let attr = lower.lookup(ROOT, &name(rank)).unwrap();
            assert_eq!((attr.ino, attr.size, attr.blocks), (rows[rank as usize + 2].1, 513, 2));
            assert_eq!(lower.open_ino(attr.ino, 0).unwrap_err().raw_os_error(), Some(EIO));
            lower.forget(attr.ino, 1).unwrap();
        }
        assert_eq!(lower.nodes.len(), 1);
        lower.readdir(h, u64::MAX, |_, _, _| panic!("past EOF")).unwrap();
        lower.closedir(h).unwrap();
    }

    #[test]
    fn repeated_subtrees_keep_distinct_children_and_pin_forgotten_parents() {
        let f = Fixture::new();
        let object = f.store.put(b"native bytes").unwrap();
        let leaf = store_directory(&f.store, [
            entry(b"file", PagedKind::File { object, len: 12 })
        ]).unwrap();
        let middle = store_directory(&f.store, [entry(b"nested", PagedKind::Directory(leaf))]).unwrap();
        let root = store_directory(&f.store, [
            entry(b"a", PagedKind::Directory(middle.clone())),
            entry(b"b", PagedKind::Directory(middle)),
        ]).unwrap();
        let mut lower = f.lower(&root);
        assert_eq!(lower.inode_attr(ROOT).unwrap().nlink, 4);
        let a = lower.lookup(ROOT, b"a").unwrap().ino;
        let b = lower.lookup(ROOT, b"b").unwrap().ino;
        let an = lower.lookup(a, b"nested").unwrap().ino;
        let bn = lower.lookup(b, b"nested").unwrap().ino;
        assert_ne!(an, bn);
        let dh = lower.opendir(an).unwrap();
        let first = lower.lookup(an, b"file").unwrap().ino;
        let second = lower.lookup(bn, b"file").unwrap().ino;
        assert_ne!(first, second);
        let fh = lower.open_ino(first, 0).unwrap();
        for ino in [a, an, first, b, bn, second] { lower.forget(ino, 1).unwrap(); }
        assert_eq!(lower.inode_attr(b).unwrap_err().raw_os_error(), Some(ESTALE));
        assert_eq!(lower.lookup(an, b"..").unwrap().ino, a);
        lower.forget(a, 1).unwrap();
        assert_eq!(lower.closedir(fh).unwrap_err().raw_os_error(), Some(EBADF));
        assert_eq!(lower.release(dh).unwrap_err().raw_os_error(), Some(EBADF));
        assert_eq!(lower.sync(dh, false).unwrap_err().raw_os_error(), Some(EBADF));
        let mut rows = Vec::new();
        lower.readdir(dh, 0, |raw, ino, next| {
            rows.push((raw.to_vec(), ino, next));
            true
        }).unwrap();
        assert_eq!(rows, [(b".".to_vec(), an, 1), (b"..".to_vec(), a, 2),
            (b"file".to_vec(), first, 3)]);
        lower.closedir(dh).unwrap();
        lower.sync(fh, true).unwrap();
        let (file, offset, count) = lower.read_span(fh, 7, 10).unwrap();
        assert_eq!((offset, count), (7, 5));
        let mut data = [0; 5];
        file.read_exact_at(&mut data, offset).unwrap();
        assert_eq!(&data, b"bytes");
        assert_eq!(lower.read_span(fh, u64::MAX, 1).unwrap().2, 0);
        lower.release(fh).unwrap();
        assert_eq!(lower.nodes.len(), 1);
        assert_eq!(lower.lookup(ROOT, b"a").unwrap().ino, a);
        assert_eq!(lower.lookup(a, b"nested").unwrap().ino, an);
        assert_eq!(lower.lookup(an, b"file").unwrap().ino, first);
    }

    #[test]
    fn distinguish_missing_bindings_and_broken_references() {
        let f = Fixture::new();
        let target = f.store.put(b"../target").unwrap();
        let dir = store_directory(&f.store, [
            entry(b"link", PagedKind::Symlink { object: target, len: 9 }),
            entry(b"wrong-size", PagedKind::File { object: target, len: 3 }),
        ]).unwrap();
        let mut lower = f.lower(&dir);
        assert_eq!(lower.lookup(ROOT, b"absent").unwrap_err().raw_os_error(), Some(2));
        let wrong = lower.lookup(ROOT, b"wrong-size").unwrap();
        assert_eq!(wrong.size, 3);
        assert_eq!(lower.open_ino(wrong.ino, 0).unwrap_err().raw_os_error(), Some(EIO));
        assert_eq!(lower.open_ino(wrong.ino, 1).unwrap_err().raw_os_error(), Some(30));
        let link = lower.lookup(ROOT, b"link").unwrap();
        assert_eq!((link.size, link.blocks), (9, 0));
        assert_eq!(lower.readlink_ino(link.ino).unwrap(), b"../target");
        fs::remove_file(f.path.join(target.to_string())).unwrap();
        assert_eq!(lower.readlink_ino(link.ino).unwrap_err().raw_os_error(), Some(EIO));
        assert_eq!(lower.inode_attr(link.ino).unwrap().size, 9);
        fs::remove_file(f.path.join(dir.top().to_string())).unwrap();
        assert_eq!(lower.lookup(ROOT, b"absent").unwrap_err().raw_os_error(), Some(EIO));
        let h = lower.opendir(ROOT).unwrap();
        assert_eq!(lower.readdir(h, 10, |_, _, _| true).unwrap_err().raw_os_error(), Some(EIO));
    }

    #[test]
    fn typed_aliases_share_only_explicit_groups_and_release_recipe_budgets() -> io::Result<()> {
        use casfs_core::paged::typed::{Builder, Entry, Group, Kind, Regular, Root, TypedPagedTree};
        use crate::TypedMountLimits;
        let fx = Fixture::new();
        let (recipe, _) = fx.store.put_chunked(&b"first"[..], Default::default())?;
        let (other, _) = fx.store.put_chunked(&b"other"[..], Default::default())?;
        let file = Regular { mode: 0o640, attrs: None, recipe, logical_bytes: 5 };
        let mut b = Builder::new(&fx.store, Default::default())?;
        let group = b.group(&Group { links: 2, primary: b"a".to_vec(), file: file.clone() })?;
        let rows = [
            ("a", Kind::Linked { group }), ("alias", Kind::Linked { group }),
            ("equal", Kind::Regular(file.clone())), ("other", Kind::Regular(Regular { recipe: other, ..file })),
        ];
        let directory = b.directory(rows.into_iter().map(|(name, kind)| Ok(Entry {
            name: name.as_bytes().to_vec(), kind,
        })))?;
        let root = b.finish(Root {mode: 0o750, attrs: None, directory}, Default::default())?;
        let tree = TypedPagedTree::open_local(&fx.store, root, Default::default())?;
        let limits = TypedMountLimits { identity_records: 2, live_nodes: 3, open_handles: 2,
            active_recipe_chunks: 1, ..Default::default() };
        let mut lower = PagedLower::from_source(Source::typed(tree, limits)?)?;
        let a = lower.lookup(ROOT,b"a")?;
        let alias = lower.lookup(ROOT,b"alias")?;
        let equal = lower.lookup(ROOT,b"equal")?;
        assert_eq!((a.ino, a.nlink), (alias.ino, 2));
        assert_ne!(a.ino, equal.ino);
        assert_eq!(lower.lookup(ROOT,b"other").unwrap_err().raw_os_error(),Some(28));
        let h = lower.open_ino(a.ino,0)?;
        let h2 = lower.open_ino(equal.ino,0)?;
        assert_eq!(lower.open_ino(alias.ino,0).unwrap_err().raw_os_error(),Some(24));
        lower.forget(equal.ino,1)?;
        lower.release(h2)?;
        let other = lower.lookup(ROOT,b"other")?;
        assert!(lower.open_ino(other.ino,0).is_err()); // first recipe still holds the only row
        lower.forget(a.ino,2)?;
        lower.release(h)?;
        assert_eq!(lower.lookup(ROOT,b"alias")?.ino, a.ino);
        let h = lower.open_ino(other.ino,0)?;
        let (fd,start,count) = lower.read_span(h,1,3)?;
        let mut data = [0;3];
        fd.read_exact_at(&mut data,start)?;
        assert_eq!((count,&data), (3,b"the"));
        lower.release(h)?;
        let tree = TypedPagedTree::open_local(&fx.store,root,Default::default())?;
        let mut limited = PagedLower::from_source(Source::typed(tree,
            TypedMountLimits { identity_records: 1, ..Default::default() })?)?;
        assert_eq!(limited.lookup(ROOT,b"a").unwrap_err().raw_os_error(), Some(28));
        assert_eq!(limited.lookup(ROOT,b"equal")?.nlink,1);
        Ok(())
    }

}
