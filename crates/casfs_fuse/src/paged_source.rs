//! Authenticated namespace bindings and data access for immutable paged mounts.
use casfs_core::{
    manifest::UserXattrs,
    pack::fastcdc::{ChunkIndex, ChunkLimits},
    paged::{
        typed::{self, TypedPagedTree},
        DirRef, PageReadLimits, PagedEntry, PagedKind, PagedTree,
    },
    ObjectId,
};
use std::{collections::HashMap, fs::File, io, num::NonZeroUsize, os::fd::FromRawFd, rc::Rc};

/// Identity records survive FORGET. Nodes, handles and decoded recipe rows
/// have independently reclaimable bounds.
#[derive(Clone, Copy, Debug)]
pub struct TypedMountLimits {
    pub identity_records: usize,
    pub live_nodes: usize,
    pub open_handles: usize,
    pub active_recipe_chunks: u32,
    pub per_recipe: ChunkLimits,
    pub attribute_bytes: u64,
}
impl Default for TypedMountLimits {
    fn default() -> Self {
        Self {
            identity_records: 1 << 18,
            live_nodes: 1 << 18,
            open_handles: 4096,
            active_recipe_chunks: 1 << 19,
            per_recipe: ChunkLimits::default(),
            attribute_bytes: 64 << 20,
        }
    }
}
#[derive(Clone)]
pub(super) enum Directory {
    Flat(DirRef),
    Typed(typed::Directory),
}
impl Directory {
    pub fn entries(&self) -> u64 {
        match self {
            Self::Flat(d) => d.direct_entries(),
            Self::Typed(d) => d.entries(),
        }
    }
    pub fn subdirectories(&self) -> u64 {
        match self {
            Self::Flat(d) => d.direct_subdirs(),
            Self::Typed(d) => d.subdirectories(),
        }
    }
}

pub(super) enum Kind {
    Directory(Directory),
    FlatFile { object: ObjectId, len: u64 },
    Recipe { recipe: ObjectId, len: u64 },
    Symlink { target: ObjectId, len: u16 },
}
pub(super) struct Metadata {
    pub mode: u16,
    pub attrs: Option<ObjectId>,
    pub kind: Kind,
    pub links: u64,
}
pub(super) enum Binding {
    Node(Metadata),
    Group(ObjectId),
}
pub(super) struct Row {
    pub name: Vec<u8>,
    pub binding: Binding,
}
fn regular(file: typed::Regular, links: u64) -> Metadata {
    Metadata {
        mode: file.mode,
        attrs: file.attrs,
        links,
        kind: Kind::Recipe {
            recipe: file.recipe,
            len: file.logical_bytes,
        },
    }
}
impl From<PagedEntry> for Row {
    fn from(e: PagedEntry) -> Self {
        let kind = match e.kind {
            PagedKind::Directory(d) => Kind::Directory(Directory::Flat(d)),
            PagedKind::File { object, len } => Kind::FlatFile { object, len },
            PagedKind::Symlink { object, len } => Kind::Symlink {
                target: object,
                len,
            },
        };
        Self {
            name: e.name,
            binding: Binding::Node(Metadata {
                mode: e.mode,
                kind,
                attrs: None,
                links: 1,
            }),
        }
    }
}
impl From<typed::Entry> for Row {
    fn from(e: typed::Entry) -> Self {
        let data = match e.kind {
            typed::Kind::Regular(file) => regular(file, 1),
            typed::Kind::Directory {
                mode,
                attrs,
                children,
            } => Metadata {
                mode,
                attrs,
                links: 1,
                kind: Kind::Directory(Directory::Typed(children)),
            },
            typed::Kind::Symlink { target, len } => Metadata {
                mode: 0o777,
                attrs: None,
                links: 1,
                kind: Kind::Symlink { target, len },
            },
            typed::Kind::Linked { group } => {
                return Self {
                    name: e.name,
                    binding: Binding::Group(group),
                }
            }
        };
        Self {
            name: e.name,
            binding: Binding::Node(data),
        }
    }
}
pub(super) struct TypedSource<'s> {
    tree: TypedPagedTree<'s>,
    limits: TypedMountLimits,
    // Hold a shared index only until its final open handle closes.
    indexes: HashMap<ObjectId, Rc<ChunkIndex>>,
    active_chunks: u32,
}
pub(super) enum Source<'s> {
    Flat(PagedTree<'s>),
    Typed(TypedSource<'s>),
}
pub(super) enum Descriptor {
    File(File),
    Recipe(Rc<ChunkIndex>),
}
fn invalid() -> io::Error {
    io::Error::from_raw_os_error(5)
}
impl<'s> Source<'s> {
    pub fn typed(tree: TypedPagedTree<'s>, limits: TypedMountLimits) -> io::Result<Self> {
        if limits.live_nodes == 0 {
            return Err(io::Error::from_raw_os_error(22));
        }
        Ok(Self::Typed(TypedSource {
            tree,
            limits,
            indexes: HashMap::new(),
            active_chunks: 0,
        }))
    }
    pub fn limits(&self) -> Option<&TypedMountLimits> {
        match self {
            Self::Typed(s) => Some(&s.limits),
            _ => None,
        }
    }
    pub fn root(&self) -> Metadata {
        let (mode, attrs, dir) = match self {
            Self::Flat(t) => (t.root_mode(), None, Directory::Flat(t.root().clone())),
            Self::Typed(s) => {
                let r = s.tree.root();
                (r.mode, r.attrs, Directory::Typed(r.directory.clone()))
            }
        };
        Metadata {
            mode,
            attrs,
            links: 1,
            kind: Kind::Directory(dir),
        }
    }
    pub fn lookup(&self, d: &Directory, name: &[u8]) -> io::Result<Option<(u64, Row)>> {
        match (self, d) {
            (Self::Flat(t), Directory::Flat(d)) => Ok(t
                .lookup_ranked(d, name)?
                .value
                .map(|(rank, e)| (rank, e.into()))),
            (Self::Typed(s), Directory::Typed(d)) => Ok(s
                .tree
                .lookup_ranked(d, name)?
                .value
                .map(|(rank, e)| (rank, e.into()))),
            _ => Err(invalid()),
        }
    }
    pub fn rows(&self, d: &Directory, start: u64, limit: NonZeroUsize) -> io::Result<Vec<Row>> {
        match (self, d) {
            (Self::Flat(t), Directory::Flat(d)) => Ok(t
                .read_dir_at(d, start, limit)?
                .value
                .entries
                .into_iter()
                .map(Into::into)
                .collect()),
            (Self::Typed(s), Directory::Typed(d)) => Ok(s
                .tree
                .read_dir_at(d, start, limit)?
                .value
                .entries
                .into_iter()
                .map(Into::into)
                .collect()),
            _ => Err(invalid()),
        }
    }
    pub fn resolve(&self, binding: Binding) -> io::Result<Metadata> {
        match (self, binding) {
            (_, Binding::Node(n)) => Ok(n),
            (Self::Typed(s), Binding::Group(id)) => {
                let g = s.tree.group(id)?.value;
                Ok(regular(g.file, g.links))
            }
            _ => Err(invalid()),
        }
    }
    pub fn attrs(&self, id: Option<ObjectId>) -> io::Result<UserXattrs> {
        match (self, id) {
            (_, None) => Ok(UserXattrs::new()),
            (Self::Typed(s), Some(id)) => Ok(s
                .tree
                .attributes(
                    id,
                    PageReadLimits {
                        max_objects: 1,
                        max_bytes: s.limits.attribute_bytes,
                    },
                )?
                .value),
            _ => Err(invalid()),
        }
    }
    pub fn symlink(&self, target: ObjectId, len: u16) -> io::Result<Vec<u8>> {
        match self {
            Self::Flat(t) => t.read_symlink(target, len),
            Self::Typed(s) => Ok(s
                .tree
                .read_symlink(&typed::Entry {
                    name: Vec::new(),
                    kind: typed::Kind::Symlink { target, len },
                })?
                .value),
        }
    }
    pub fn open(&mut self, kind: &Kind) -> io::Result<(Descriptor, u64)> {
        match (self, kind) {
            (Self::Flat(t), Kind::FlatFile { object, len }) => Ok((
                Descriptor::File(t.open_file(*object, *len).map_err(|_| invalid())?),
                *len,
            )),
            (Self::Typed(s), Kind::Recipe { recipe, len }) => {
                let index = if let Some(index) = s.indexes.get(recipe) {
                    if index.recipe().logical_bytes != *len {
                        return Err(invalid());
                    }
                    index.clone()
                } else {
                    let limits = ChunkLimits {
                        max_chunks: s
                            .limits
                            .per_recipe
                            .max_chunks
                            .min(s.limits.active_recipe_chunks - s.active_chunks),
                        ..s.limits.per_recipe
                    };
                    let index = Rc::new(
                        ChunkIndex::open(s.tree.store(), *recipe, limits).map_err(|_| invalid())?,
                    );
                    if index.recipe().logical_bytes != *len {
                        return Err(invalid());
                    }
                    s.active_chunks += index.recipe().chunks.len() as u32;
                    s.indexes.insert(*recipe, index.clone());
                    index
                };
                Ok((Descriptor::Recipe(index), *len))
            }
            (_, Kind::Directory(_)) => Err(io::Error::from_raw_os_error(21)),
            (_, Kind::Symlink { .. }) => Err(io::Error::from_raw_os_error(40)),
            _ => Err(invalid()),
        }
    }
    pub fn close(&mut self, fd: Descriptor) {
        if let (Self::Typed(s), Descriptor::Recipe(index)) = (self, fd) {
            if Rc::strong_count(&index) == 2 {
                s.active_chunks -= index.recipe().chunks.len() as u32;
                s.indexes.remove(&index.recipe_id());
            }
        }
    }
    pub fn span(
        &self,
        fd: &Descriptor,
        offset: u64,
        available: usize,
    ) -> io::Result<(File, u64, usize)> {
        match (self, fd) {
            (_, Descriptor::File(f)) => Ok((f.try_clone()?, offset, available)),
            (Self::Typed(s), Descriptor::Recipe(i)) => {
                let mut spans = i.spans(offset, available as u64);
                if spans.len() == 1 {
                    let span = spans.next().unwrap();
                    return Ok((
                        span.open(s.tree.store()).map_err(|_| invalid())?,
                        span.chunk_offset,
                        available,
                    ));
                }
                unsafe extern "C" {
                    fn memfd_create(name: *const std::ffi::c_char, flags: u32) -> i32;
                }
                let raw = unsafe { memfd_create(c"casfs-paged-range".as_ptr(), 1) };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut out = unsafe { File::from_raw_fd(raw) };
                if i.read_to(s.tree.store(), offset, available as u64, &mut out)
                    .map_err(|_| invalid())?
                    != available as u64
                {
                    return Err(invalid());
                }
                Ok((out, 0, available))
            }
            _ => Err(invalid()),
        }
    }
}
