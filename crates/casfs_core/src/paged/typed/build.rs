use super::*;
use crate::{
    chunked_generation as flat,
    paged::{
        capacity, valid_name, writer::IndexBuilder, Edge, LEAF_ROWS, MAX_LEVEL, MAX_PAGE_BYTES,
    },
};
use std::{collections::BTreeMap, fs::File};

#[derive(Clone, Copy, Debug, Default)]
pub struct BuildUsage {
    pub entries: u64,
    pub objects: u64,
    pub metadata_bytes: u64,
}
/// One mutation lease and cumulative write budgets span all child directories
/// through root-last publication. A failure may leave unreachable CAS objects.
pub struct Builder<'a> {
    store: &'a Store,
    limits: Limits,
    usage: BuildUsage,
    _lease: File,
}
impl<'a> Builder<'a> {
    pub fn new(store: &'a Store, limits: Limits) -> io::Result<Self> {
        store.typed_access()?;
        Ok(Self {
            store,
            limits,
            usage: BuildUsage::default(),
            _lease: store.mutation_lease()?,
        })
    }
    pub fn usage(&self) -> BuildUsage {
        self.usage
    }
    fn put(&mut self, b: &[u8]) -> io::Result<ObjectId> {
        if self.usage.objects >= self.limits.max_objects as u64
            || b.len() as u64 > self.limits.max_metadata_bytes - self.usage.metadata_bytes
        {
            return Err(invalid("typed construction object or byte limit exceeded"));
        }
        let id = self.store.put_held(b)?;
        self.usage.objects += 1;
        self.usage.metadata_bytes += b.len() as u64;
        Ok(id)
    }
    pub fn attributes(&mut self, attrs: &UserXattrs) -> io::Result<ObjectId> {
        let room = self.limits.max_metadata_bytes - self.usage.metadata_bytes;
        self.put(&codec::encode_attrs(attrs, room)?)
    }
    pub fn group(&mut self, group: &Group) -> io::Result<ObjectId> {
        self.put(&codec::encode_group(group)?)
    }
    pub fn symlink(&mut self, target: &[u8]) -> io::Result<Kind> {
        codec::target(target)?;
        Ok(Kind::Symlink {
            target: self.put(target)?,
            len: target.len() as u16,
        })
    }
    fn leaf(&mut self, rows: &[Entry]) -> io::Result<DirRef> {
        let bytes = codec::leaf(rows)?;
        if bytes.len() as u64 > MAX_PAGE_BYTES {
            return Err(invalid("typed leaf byte limit exceeded"));
        }
        Ok(DirRef {
            level: 0,
            top: self.put(&bytes)?,
            direct_entries: rows.len() as u64,
            direct_subdirs: rows
                .iter()
                .filter(|r| matches!(r.kind, Kind::Directory { .. }))
                .count() as u64,
        })
    }
    fn push_leaf(&mut self, rows: &[Entry], index: &mut IndexBuilder) -> io::Result<()> {
        let child = self.leaf(rows)?;
        let edge = Edge {
            first: rows[0].name.clone(),
            last: rows[rows.len() - 1].name.clone(),
            child,
        };
        index.push(edge, &mut |b| self.put(b))
    }
    /// Input is strictly sorted by raw basename. Only one leaf and one group
    /// of index edges per level are buffered.
    pub fn directory(
        &mut self,
        rows: impl IntoIterator<Item = io::Result<Entry>>,
    ) -> io::Result<Directory> {
        let mut leaf = Vec::with_capacity(LEAF_ROWS);
        let mut index = IndexBuilder::default();
        let mut previous = Vec::new();
        let mut count = 0;
        for row in rows {
            let e = row?;
            if self.usage.entries >= self.limits.max_entries || count >= capacity(MAX_LEVEL) {
                return Err(invalid("typed construction entry limit exceeded"));
            }
            if !valid_name(&e.name) || e.name <= previous {
                return Err(invalid("invalid or unsorted typed directory input"));
            }
            self.usage.entries += 1;
            count += 1;
            previous.clone_from(&e.name);
            leaf.push(e);
            if leaf.len() == LEAF_ROWS {
                self.push_leaf(&leaf, &mut index)?;
                leaf.clear();
            }
        }
        if count == 0 {
            return Ok(Directory(self.leaf(&[])?));
        }
        if !leaf.is_empty() {
            self.push_leaf(&leaf, &mut index)?;
        }
        Ok(Directory(index.finish(&mut |b| self.put(b))?))
    }
    /// Authenticate all metadata dependencies, including alias primary bindings
    /// and recipe lengths, before making the generation root visible. Chunk
    /// payloads are retained by ID and may reside in a bounded origin.
    pub fn finish(mut self, root: Root, chunks: ChunkLimits) -> io::Result<ObjectId> {
        let bytes = codec::encode_root(&root)?;
        retain::check_pending(self.store, &root, &bytes, self.limits, chunks)?;
        self.put(&bytes)
    }
}

/// Offline adapter for a bounded older full generation. Large producers can
/// submit sorted directory streams directly and never build a flat manifest.
pub fn from_chunked(
    store: &Store,
    tree: &flat::ChunkedGeneration,
    limits: Limits,
    chunks: ChunkLimits,
) -> io::Result<ObjectId> {
    let mut out = Builder::new(store, limits)?;
    if tree.entries().len() as u64 > limits.max_entries {
        return Err(invalid("flat conversion exceeds entry limit"));
    }
    let all: Vec<_> = tree.entries().collect();
    let mut link_counts = BTreeMap::new();
    for entry in &all {
        if let flat::Kind::Alias { primary } = entry.kind {
            *link_counts.entry(primary).or_insert(1u64) += 1;
        }
    }
    let mut groups = BTreeMap::new();
    let mut recipes = BTreeMap::new();
    let mut dirs = BTreeMap::<Vec<u8>, Vec<Entry>>::new();
    let mut directory_meta = BTreeMap::new();
    let mut read_bytes = 0;
    dirs.insert(Vec::new(), Vec::new());
    for (i, e) in all.iter().enumerate() {
        let at = e.path.iter().rposition(|&b| b == b'/');
        let (parent, name) = at.map_or((&[][..], e.path), |n| (&e.path[..n], &e.path[n + 1..]));
        let attrs = tree
            .xattr_table()
            .get(e.path)
            .map(|a| out.attributes(a))
            .transpose()?;
        let kind = match e.kind {
            flat::Kind::Regular { mode, recipe } => {
                if !recipes.contains_key(&recipe) {
                    let mut len = 0;
                    read_bytes += store.visit_recipe_chunks(
                        recipe,
                        chunks,
                        limits.max_metadata_bytes - read_bytes,
                        |c| {
                            len += u64::from(c.bytes);
                            Ok(())
                        },
                    )?;
                    recipes.insert(recipe, len);
                }
                let f = Regular {
                    mode,
                    attrs,
                    recipe,
                    logical_bytes: recipes[&recipe],
                };
                if let Some(&links) = link_counts.get(&i) {
                    let id = out.group(&Group {
                        links,
                        primary: e.path.to_vec(),
                        file: f,
                    })?;
                    groups.insert(i, id);
                    Kind::Linked { group: id }
                } else {
                    Kind::Regular(f)
                }
            }
            flat::Kind::Alias { primary } => Kind::Linked {
                group: *groups
                    .get(&primary)
                    .ok_or_else(|| invalid("unknown flat hardlink primary"))?,
            },
            flat::Kind::Symlink { target, .. } => out.symlink(target)?,
            flat::Kind::Directory { mode } => {
                dirs.insert(e.path.to_vec(), Vec::new());
                directory_meta.insert(e.path.to_vec(), (mode, attrs));
                continue;
            }
        };
        dirs.get_mut(parent)
            .ok_or_else(|| invalid("missing flat parent directory"))?
            .push(Entry {
                name: name.to_vec(),
                kind,
            });
    }
    let root_attrs = tree
        .xattr_table()
        .get(&[][..])
        .map(|a| out.attributes(a))
        .transpose()?;
    while let Some((path, mut rows)) = dirs.pop_last() {
        rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let directory = out.directory(rows.into_iter().map(Ok))?;
        if path.is_empty() {
            return out.finish(
                Root {
                    mode: tree.root_mode(),
                    attrs: root_attrs,
                    directory,
                },
                chunks,
            );
        }
        let (mode, attrs) = directory_meta
            .remove(&path)
            .ok_or_else(|| invalid("missing flat directory inode"))?;
        let at = path.iter().rposition(|&b| b == b'/');
        let (parent, name) =
            at.map_or((&[][..], path.as_slice()), |n| (&path[..n], &path[n + 1..]));
        dirs.get_mut(parent)
            .ok_or_else(|| invalid("missing flat directory parent"))?
            .push(Entry {
                name: name.to_vec(),
                kind: Kind::Directory {
                    mode,
                    attrs,
                    children: directory,
                },
            });
    }
    Err(invalid("missing flat root"))
}
