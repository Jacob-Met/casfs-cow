use super::{linux, *};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, Metadata},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
};

type Identity = (u64, u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    inode: Identity,
    mode: u32,
    links: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl From<Metadata> for Stamp {
    fn from(m: Metadata) -> Self {
        Self {
            inode: (m.dev(), m.ino()),
            mode: m.mode(),
            links: m.nlink(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}
impl Stamp {
    fn permissions(self) -> u16 {
        (self.mode & 0o7777) as u16
    }
    fn is_dir(self) -> bool {
        self.mode & 0o170000 == 0o040000
    }
}

fn changed() -> io::Error {
    invalid("source tree changed during capture")
}

struct Walk {
    directories: HashSet<Identity>,
    entries: usize,
    path_bytes: usize,
    store_dir: Identity,
}
impl Walk {
    fn new(store_dir: Identity) -> Self {
        Self {
            directories: HashSet::new(),
            entries: 0,
            path_bytes: 0,
            store_dir,
        }
    }

    fn visit(
        &mut self,
        dir: &File,
        prefix: &[u8],
        depth: usize,
        observe: &mut impl FnMut(&[u8], &File, Stamp) -> io::Result<()>,
    ) -> io::Result<()> {
        let before = Stamp::from(dir.metadata()?);
        if before.inode == self.store_dir {
            return Err(invalid("CAS overlaps source tree"));
        }
        if !self.directories.insert(before.inode) {
            return Err(invalid("repeated directory inode"));
        }
        let anchored = linux::fdpath(dir);
        for item in fs::read_dir(&anchored)? {
            let name = item?.file_name();
            let component = name.as_bytes();
            let mut path = prefix.to_vec();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(component);
            self.entries += 1;
            self.path_bytes += path.len();
            if self.entries > MAX_ENTRIES
                || self.path_bytes > MAX_BYTES
                || path.len() > MAX_PATH
                || depth > MAX_DEPTH
                || component.len() > 255
            {
                return Err(invalid("source tree exceeds v1 limits"));
            }
            let pinned = linux::pin(&anchored.join(&name))?;
            let stamp = Stamp::from(pinned.metadata()?);
            observe(&path, &pinned, stamp)?;
            if stamp.is_dir() {
                self.visit(&pinned, &path, depth + 1, observe)?;
            }
            if Stamp::from(pinned.metadata()?) != stamp {
                return Err(changed());
            }
        }
        if Stamp::from(dir.metadata()?) != before {
            return Err(changed());
        }
        Ok(())
    }
}

pub(super) fn capture(store: &Store, root: &Path) -> io::Result<Manifest> {
    let directory = linux::dir(root)?;
    let resolved = fs::read_link(linux::fdpath(&directory))?;
    if resolved.starts_with(&store.root) || store.root.starts_with(&resolved) {
        return Err(invalid("CAS overlaps source tree"));
    }
    let _capture = store.mutation_lease()?;
    let root_stamp = Stamp::from(directory.metadata()?);
    let cas_inode = Stamp::from(fs::metadata(&store.root)?).inode;
    let mut room = MAX_BYTES;
    let root_attrs = native_xattrs::read(&File::open(linux::fdpath(&directory))?, &mut room)?;
    let mut attributes = HashMap::new();
    let mut stamps = BTreeMap::new();
    let mut primaries = HashMap::new();
    let mut target_bytes = 0;
    Walk::new(cas_inode).visit(&directory, &[], 1, &mut |path, pinned, stamp| {
        stamps.insert(path.to_vec(), stamp);
        if stamp.is_dir() {
            let attrs = native_xattrs::read(&File::open(linux::fdpath(pinned))?, &mut room)?;
            if !attrs.is_empty() { attributes.insert(stamp.inode, attrs); }
            return Ok(());
        }
        if let Some((earlier, _)) = primaries.get(&stamp.inode) {
            if *earlier != stamp {
                return Err(changed());
            }
            return Ok(());
        }
        let mode = stamp.permissions();
        let kind = match stamp.mode & 0o170000 {
            0o100000 => {
                let readable = File::open(linux::fdpath(pinned))?;
                let attrs = native_xattrs::read(&readable, &mut room)?;
                if !attrs.is_empty() { attributes.insert(stamp.inode, attrs); }
                let id = store.put_reader_held(readable)?;
                EntryKind::Regular { mode, id }
            }
            0o120000 => {
                let target = linux::symlink_target(pinned)?;
                target_bytes += target.len();
                if target_bytes > MAX_BYTES || mode != 0o777 {
                    return Err(invalid("unsupported symlink metadata"));
                }
                EntryKind::Symlink { mode, target }
            }
            _ => return Err(invalid("unsupported special source node")),
        };
        primaries.insert(stamp.inode, (stamp, kind));
        Ok(())
    })?;

    // Re-check names as well as object metadata after hashing. No live Linux
    // directory walk can promise an atomic snapshot against arbitrary writers.
    let again = linux::dir(root)?;
    if Stamp::from(again.metadata()?) != root_stamp {
        return Err(changed());
    }
    let mut check = Walk::new(cas_inode);
    check.visit(&again, &[], 1, &mut |path, _, stamp| {
        if stamps.get(path) != Some(&stamp) {
            return Err(changed());
        }
        Ok(())
    })?;
    if check.entries != stamps.len() {
        return Err(changed());
    }

    let mut xattrs = ManifestXattrs::new();
    if !root_attrs.is_empty() { xattrs.insert(Vec::new(), root_attrs); }
    let mut entries = Vec::with_capacity(stamps.len());
    let mut indices = HashMap::new();
    for (path, stamp) in stamps {
        let kind = if stamp.is_dir() {
            EntryKind::Directory {
                mode: stamp.permissions(),
            }
        } else if let Some(&primary) = indices.get(&stamp.inode) {
            EntryKind::Alias { primary }
        } else {
            indices.insert(stamp.inode, entries.len());
            primaries.remove(&stamp.inode).expect("captured inode").1
        };
        if let Some(attrs) = attributes.remove(&stamp.inode) { xattrs.insert(path.clone(), attrs); }
        entries.push(Entry { path, kind });
    }
    let manifest = Manifest {
        root_mode: root_stamp.permissions(),
        entries,
        xattrs,
    };
    // Enforce the combined wire size on capture as well as decode/store.
    manifest.encode()?;
    Ok(manifest)
}
