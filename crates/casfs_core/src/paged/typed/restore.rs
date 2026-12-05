//! One pass over the expanded namespace. Each stack frame holds one directory
//! descriptor and at most one leaf. Linked files are staged outside the tree,
//! so a binding can precede its declared primary or live inside a sealed directory.
use super::*;
use crate::{manifest::restore, pinned};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, File},
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::Path,
    vec::IntoIter,
};

#[derive(Clone, Copy, Debug)]
pub struct RestoreLimits {
    pub max_entries: u64,
    /// Sum of regular file lengths across all bindings, including hardlinks.
    pub max_logical_bytes: u64,
    /// Sum of raw relative path lengths across output bindings, including separators.
    pub max_path_bytes: u64,
    pub max_groups: usize,
    /// Encoded attribute bytes installed, counted once per output inode.
    pub max_xattr_bytes: u64,
}
impl Default for RestoreLimits {
    fn default() -> Self {
        Self {
            max_entries: 4_000_000,
            max_logical_bytes: 1 << 40,
            max_path_bytes: 1 << 30,
            max_groups: 131_072,
            max_xattr_bytes: 1 << 30,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RestoreUsage {
    pub entries: u64,
    pub logical_bytes: u64,
    /// Bytes streamed through the canonical FastCDC and whole-content verifier.
    pub written_bytes: u64,
    pub path_bytes: u64,
    pub groups: usize,
    pub xattr_bytes: u64,
}

fn charge(used: &mut u64, n: u64, ceiling: u64, reason: &'static str) -> io::Result<()> {
    if n > ceiling - *used {
        return Err(invalid(reason));
    }
    *used += n;
    Ok(())
}

struct Frame {
    fd: File,
    dir: Directory,
    mode: u16,
    attrs: Option<ObjectId>,
    path_len: usize,
    fetched: u64,
    eof: bool,
    rows: IntoIter<Entry>,
}
impl Frame {
    fn new(fd: File, dir: Directory, mode: u16, attrs: Option<ObjectId>, path_len: usize) -> Self {
        Self {
            fd,
            dir,
            mode,
            attrs,
            path_len,
            fetched: 0,
            eof: false,
            rows: Vec::new().into_iter(),
        }
    }
    fn next(&mut self, tree: &TypedPagedTree<'_>) -> io::Result<Option<Entry>> {
        if let Some(e) = self.rows.next() {
            return Ok(Some(e));
        }
        if self.eof {
            return Ok(None);
        }
        let batch = tree
            .read_dir_at(&self.dir, self.fetched, NonZeroUsize::MAX)?
            .value;
        self.fetched += batch.entries.len() as u64;
        if self.fetched > self.dir.entries()
            || batch.eof != (self.fetched == self.dir.entries())
            || (batch.entries.is_empty() && !batch.eof)
        {
            return Err(invalid("inconsistent typed directory export cursor"));
        }
        self.eof = batch.eof;
        self.rows = batch.entries.into_iter();
        Ok(self.rows.next())
    }
}

struct Linked {
    descriptor: Group,
    seen: u64,
    saw_primary: bool,
}
struct Export<'a> {
    tree: TypedPagedTree<'a>,
    limits: RestoreLimits,
    chunks: ChunkLimits,
    usage: RestoreUsage,
    groups: BTreeMap<ObjectId, Linked>,
}
impl Export<'_> {
    fn attrs(&mut self, id: Option<ObjectId>) -> io::Result<Option<UserXattrs>> {
        let Some(id) = id else { return Ok(None) };
        let read = self.tree.attributes(
            id,
            PageReadLimits {
                max_objects: 1,
                max_bytes: self.limits.max_xattr_bytes - self.usage.xattr_bytes,
            },
        )?;
        self.usage.xattr_bytes += read.receipt.encoded_bytes;
        Ok(Some(read.value))
    }
    fn logical(&mut self, size: u64) -> io::Result<()> {
        charge(
            &mut self.usage.logical_bytes,
            size,
            self.limits.max_logical_bytes,
            "typed checkout logical byte budget exceeded",
        )
    }
    fn write_inode(&mut self, f: &Regular, path: &Path) -> io::Result<()> {
        let store = self.tree.store();
        let recipe = store.load_chunk_recipe(f.recipe, self.chunks)?;
        if recipe.logical_bytes != f.logical_bytes {
            return Err(invalid("typed checkout recipe length mismatch"));
        }
        let attrs = self.attrs(f.attrs)?;
        restore::create_regular(path, f.mode, attrs.as_ref(), |output| {
            store.verify_chunk_stream(&recipe, output)
        })?;
        self.usage.written_bytes += recipe.logical_bytes;
        Ok(())
    }
    fn link(
        &mut self,
        stage: &File,
        parent: &File,
        name: &OsStr,
        relative: &[u8],
        id: ObjectId,
    ) -> io::Result<()> {
        let anchor_name = id.to_string();
        let anchor = pinned::fdpath(stage).join(&anchor_name);
        if let Some(g) = self.groups.get(&id) {
            self.logical(g.descriptor.file.logical_bytes)?;
        } else {
            if self.groups.len() >= self.limits.max_groups {
                return Err(invalid("typed checkout hardlink group budget exceeded"));
            }
            let descriptor = self.tree.group(id)?.value;
            self.logical(descriptor.file.logical_bytes)?;
            self.write_inode(&descriptor.file, &anchor)?;
            self.groups.insert(
                id,
                Linked {
                    descriptor,
                    seen: 0,
                    saw_primary: false,
                },
            );
            self.usage.groups += 1;
        }
        let group = self.groups.get_mut(&id).unwrap();
        if group.seen >= group.descriptor.links {
            return Err(invalid("too many bindings for typed hardlink group"));
        }
        group.saw_primary |= group.descriptor.primary == relative;
        group.seen += 1;
        if group.seen == group.descriptor.links {
            if !group.saw_primary {
                return Err(invalid("missing canonical typed hardlink primary"));
            }
            // The last binding consumes the staging name; observers never see an extra link.
            pinned::rename_noreplace(stage, OsStr::new(&anchor_name), parent, name)
        } else {
            fs::hard_link(&anchor, pinned::fdpath(parent).join(name))
        }
    }
    fn run(&mut self, stage: &File, root_fd: &File) -> io::Result<RestoreUsage> {
        let root = self.tree.root();
        let mut frames = vec![Frame::new(
            root_fd.try_clone()?,
            root.directory.clone(),
            root.mode,
            root.attrs,
            0,
        )];
        let mut relative = Vec::new();
        while !frames.is_empty() {
            let depth = frames.len();
            let parent = frames.last_mut().unwrap();
            let Some(row) = parent.next(&self.tree)? else {
                let done = frames.pop().unwrap();
                let attrs = self.attrs(done.attrs)?;
                restore::finish_directory(&pinned::fdpath(&done.fd), done.mode, attrs.as_ref())?;
                continue;
            };
            relative.truncate(parent.path_len);
            if !relative.is_empty() {
                relative.push(b'/');
            }
            relative.extend_from_slice(&row.name);
            if relative.len() > 4095 || depth > 256 {
                return Err(invalid("typed checkout path exceeds format bounds"));
            }
            charge(
                &mut self.usage.entries,
                1,
                self.limits.max_entries,
                "typed checkout entry budget exceeded",
            )?;
            charge(
                &mut self.usage.path_bytes,
                relative.len() as u64,
                self.limits.max_path_bytes,
                "typed checkout path byte budget exceeded",
            )?;
            let name = OsStr::from_bytes(&row.name);
            let path = pinned::fdpath(&parent.fd).join(name);
            match &row.kind {
                Kind::Regular(f) => {
                    self.logical(f.logical_bytes)?;
                    self.write_inode(f, &path)?;
                }
                Kind::Symlink { .. } => {
                    let target = self.tree.read_symlink(&row)?.value;
                    symlink(OsStr::from_bytes(&target), &path)?;
                }
                Kind::Linked { group } => self.link(stage, &parent.fd, name, &relative, *group)?,
                Kind::Directory {
                    children,
                    mode,
                    attrs,
                } => {
                    if frames.iter().any(|frame| frame.dir.top() == children.top()) {
                        return Err(invalid("cycle in typed checkout directories"));
                    }
                    restore::private_dir(&path)?;
                    frames.push(Frame::new(
                        pinned::pin(&path)?,
                        children.clone(),
                        *mode,
                        *attrs,
                        relative.len(),
                    ));
                }
            }
        }
        if self.groups.values().any(|g| g.seen != g.descriptor.links) {
            return Err(invalid("typed checkout hardlink count mismatch"));
        }
        Ok(self.usage)
    }
}

/// Stream a verified Linux checkout into a new name in a trusted parent.
/// Every recipe is checked against its declared size, chunk hashes, canonical
/// cut points and assembled content digest. Ordinary errors discard private
/// staging; a process crash can leave a private staging directory. The final
/// rename never replaces an existing destination. No whole payload is put in CAS.
pub fn restore_new(
    store: &Store,
    root: ObjectId,
    dest: impl AsRef<Path>,
    limits: RestoreLimits,
    chunks: ChunkLimits,
) -> io::Result<RestoreUsage> {
    chunks.validate()?;
    store.typed_access()?;
    let _lease = store.mutation_lease()?;
    let tree = TypedPagedTree::open_local(store, root, PageReadLimits::default())?;
    let mut export = Export {
        tree,
        limits,
        chunks,
        usage: Default::default(),
        groups: BTreeMap::new(),
    };
    restore::checkout_new(store, dest.as_ref(), |stage, root| export.run(stage, root))
}
