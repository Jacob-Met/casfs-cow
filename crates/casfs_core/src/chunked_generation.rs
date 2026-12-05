//! Full directory generations whose regular entries address FastCDC recipes.
//! The wire format is CASFSCG1 followed by one canonical full manifest metadata
//! table. The distinct outer object ID is the generation identity. There is no
//! delta format. Neither a recipe's whole-content claim nor an ordinary V1/V2
//! whole-file ID is a substitute for its recipe ID.
use crate::{
    manifest::{self, Manifest, ManifestXattrs, UserXattrs},
    pack::fastcdc::{ChunkIndex, ChunkLimits},
    ObjectId, Store,
};
use std::{collections::BTreeSet, io, path::Path};

const MAGIC: &[u8; 8] = b"CASFSCG1";
const MAX_BYTES: usize = MAGIC.len() + manifest::MAX_BYTES;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind<'a> {
    Directory { mode: u16 },
    Regular { mode: u16, recipe: ObjectId },
    Symlink { mode: u16, target: &'a [u8] },
    Alias { primary: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry<'a> {
    pub path: &'a [u8],
    pub kind: Kind<'a>,
}

impl<'a> Entry<'a> {
    fn from_recipe_row(row: &'a manifest::Entry) -> Self {
        let kind = match &row.kind {
            manifest::EntryKind::Directory { mode } => Kind::Directory { mode: *mode },
            manifest::EntryKind::Regular { mode, id } => Kind::Regular { mode: *mode, recipe: *id },
            manifest::EntryKind::Symlink { mode, target } => Kind::Symlink { mode: *mode, target },
            manifest::EntryKind::Alias { primary } => Kind::Alias { primary: *primary },
        };
        Self { path: &row.path, kind }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkedGeneration {
    metadata: Manifest,
}

impl ChunkedGeneration {
    /// Paths are in canonical raw-byte order. Every regular row explicitly names
    /// a recipe. A constructor validates the tree without fetching its objects.
    pub fn from_entries(root_mode: u16, entries: &[Entry<'_>], attrs: ManifestXattrs) -> io::Result<Self> {
        if entries.len() > manifest::MAX_ENTRIES {
            return Err(invalid("too many chunked generation entries"));
        }
        let mut remaining = manifest::MAX_BYTES;
        let mut rows = Vec::new();
        rows.try_reserve_exact(entries.len()).map_err(io::Error::other)?;
        for row in entries {
            let target_len = match row.kind { Kind::Symlink { target, .. } => target.len(), _ => 0 };
            remaining = remaining.checked_sub(row.path.len()).and_then(|n| n.checked_sub(target_len))
                .ok_or_else(|| invalid("chunked generation exceeds metadata bound"))?;
            let kind = match row.kind {
                Kind::Directory { mode } => manifest::EntryKind::Directory { mode },
                Kind::Regular { mode, recipe } => manifest::EntryKind::Regular { mode, id: recipe },
                Kind::Symlink { mode, target } => manifest::EntryKind::Symlink { mode, target: target.to_vec() },
                Kind::Alias { primary } => manifest::EntryKind::Alias { primary },
            };
            rows.push(manifest::Entry { path: row.path.to_vec(), kind });
        }
        Ok(Self { metadata: Manifest::from_entries(root_mode, rows)?.with_xattrs(attrs)? })
    }

    pub fn root_mode(&self) -> u16 { self.metadata.root_mode() }

    pub fn xattrs(&self, path: &[u8]) -> Option<&UserXattrs> { self.metadata.xattrs(path) }

    pub fn xattr_table(&self) -> &ManifestXattrs { self.metadata.xattr_table() }

    pub fn entries(&self) -> impl ExactSizeIterator<Item = Entry<'_>> {
        self.metadata.entries().iter().map(Entry::from_recipe_row)
    }

    /// Open the recipe named by a regular path or its in-tree hardlink.
    pub fn open_file(&self, store: &Store, path: &[u8], limits: ChunkLimits) -> io::Result<ChunkIndex> {
        let rows = self.metadata.entries();
        let position = rows.binary_search_by(|entry| entry.path.as_slice().cmp(path))
            .map_err(|_| io::Error::from(io::ErrorKind::NotFound))?;
        let primary = match rows[position].kind {
            manifest::EntryKind::Alias { primary } => primary,
            _ => position,
        };
        match rows[primary].kind {
            manifest::EntryKind::Regular { id, .. } => ChunkIndex::open(store, id, limits),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a regular path")),
        }
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let metadata = self.metadata.encode()?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(MAGIC.len() + metadata.len()).map_err(io::Error::other)?;
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&metadata);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let metadata = bytes.strip_prefix(MAGIC).ok_or_else(|| invalid("expected a chunked generation"))?;
        Ok(Self { metadata: Manifest::decode(metadata)? })
    }

    pub fn store(&self, store: &Store) -> io::Result<ObjectId> {
        store.typed_access()?;
        store.put(&self.encode()?)
    }

    pub fn load(store: &Store, id: ObjectId) -> io::Result<Self> {
        Self::load_bounded(store, id, MAX_BYTES as u64).map(|(generation, _)| generation)
    }

    fn load_bounded(store: &Store, id: ObjectId, budget: u64) -> io::Result<(Self, u64)> {
        store.typed_access()?;
        let maximum = MAX_BYTES.min(usize::try_from(budget).unwrap_or(usize::MAX));
        let bytes = store.chunk_object(id, maximum, None)?;
        Ok((Self::decode(&bytes)?, bytes.len() as u64))
    }

    /// Restore into a private staging tree. Check canonical cut points,
    /// component digests and each assembled content claim before publication.
    /// No whole-file object is installed in the CAS.
    pub fn restore_new(&self, store: &Store, destination: impl AsRef<Path>, limits: ChunkLimits) -> io::Result<()> {
        limits.validate()?;
        store.typed_access()?;
        manifest::restore_with(&self.metadata, store, destination.as_ref(), |recipe_id, file| {
            let recipe = store.load_chunk_recipe(recipe_id, limits)?;
            store.verify_chunk_stream(&recipe, file)
        })
    }
}

/// Sorted physical object IDs reachable from explicitly typed generations.
/// Recipe and generation metadata are authenticated. Chunk payloads are marked
/// without being read; use a full restore or ChunkIndex::verify_content for data verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedObjects {
    pub objects: BTreeSet<ObjectId>,
    pub metadata_bytes: u64,
}

/// Fail closed if a metadata edge cannot be authenticated, or if either
/// aggregate budget is exceeded. Each distinct recipe is decoded and charged
/// once. GC callers hold their Store lease throughout retention and sweep.
pub fn retained_objects(
    store: &Store, generation: ObjectId, max_objects: usize, max_metadata_bytes: u64, limits: ChunkLimits,
) -> io::Result<RetainedObjects> {
    retained_generations(store, &[generation], max_objects, max_metadata_bytes, limits)
}

/// Mark up to 256 explicitly typed roots under one budget. Every distinct
/// generation and recipe is authenticated and charged once. A chunk payload
/// contributes an ID without being read. Recipe roles are tracked separately:
/// a payload can itself contain the serialized bytes of a generation or recipe.
///
/// Each object's encoded size is checked before allocation. The two phases
/// keep at most one decoded generation or one encoded recipe live at a time.
/// GC callers keep their store lease through mark and sweep.
pub fn retained_generations(
    store: &Store, generations: &[ObjectId], max_objects: usize, max_metadata_bytes: u64, limits: ChunkLimits,
) -> io::Result<RetainedObjects> {
    limits.validate()?;
    store.typed_access()?;
    if generations.len() > 256 { return Err(invalid("chunked generation root limit exceeded")); }
    let mut objects = BTreeSet::new();
    let add = |objects: &mut BTreeSet<ObjectId>, id| -> io::Result<()> {
        if !objects.contains(&id) {
            if objects.len() >= max_objects { return Err(invalid("chunked generation object budget exceeded")); }
            objects.insert(id);
        }
        Ok(())
    };
    let roots: BTreeSet<_> = generations.iter().copied().collect();
    let mut recipes = BTreeSet::new();
    let mut metadata_bytes = 0;
    for root in roots {
        add(&mut objects, root)?;
        let (tree, size) = ChunkedGeneration::load_bounded(store, root, max_metadata_bytes - metadata_bytes)?;
        metadata_bytes += size;
        for entry in tree.entries() {
            if let Kind::Regular { recipe, .. } = entry.kind {
                add(&mut objects, recipe)?;
                recipes.insert(recipe);
            }
        }
    }
    for recipe in recipes {
        let size = store.visit_recipe_chunks(recipe, limits, max_metadata_bytes - metadata_bytes,
            |chunk| add(&mut objects, chunk.id))?;
        metadata_bytes += size;
    }
    Ok(RetainedObjects { objects, metadata_bytes })
}

mod seed;
pub use seed::{materialize_chunked_generation, seed_chunked_metadata, MaterializedGeneration, SeededMetadata};
