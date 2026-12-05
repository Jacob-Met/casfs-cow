//! Root-last transfer of one full typed generation. The wire graph is the
//! generation digest → recipe digests → chunk digests. FastCDC's whole-content
//! claim is checked by streaming and is never installed as a whole object.
use super::{invalid, BlobKey, GenerationLimits, GenerationTransfer, ObjectBackend};
use crate::{
    chunked_generation::{ChunkedGeneration, Kind},
    manifest, pack::fastcdc::{ChunkRecipe, ChunkRef, MAX_CHUNK_BYTES},
    ObjectId, Store,
};
use std::{collections::BTreeSet, fmt, io::{self, ErrorKind}};

#[derive(Clone, Copy)]
enum Direction { Push, Pull }

impl Direction {
    fn metadata(self, store: &Store, remote: &impl ObjectBackend, key: BlobKey, id: ObjectId,
                maximum: usize) -> io::Result<Vec<u8>> {
        match store.chunk_object(id, maximum, None) {
            Err(e) if matches!(self, Self::Pull) && e.kind() == ErrorKind::NotFound => {
                fetch(remote, key, id, maximum)
            }
            result => result,
        }
    }

    fn publish(self, store: &Store, remote: &impl ObjectBackend, key: BlobKey,
               id: ObjectId, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Push => {
                if !remote.has_verified(key, id, bytes.len() as u64)? {
                    remote.install(key, id, bytes)?;
                }
            }
            Self::Pull => {
                if store.put_held(bytes)? != id { return Err(invalid("installed metadata digest mismatch")); }
            }
        }
        Ok(())
    }

    /// True for a copied chunk. A verified destination hit transfers no body.
    fn chunk(self, store: &Store, remote: &impl ObjectBackend, chunk: ChunkRef) -> io::Result<bool> {
        let key = BlobKey::Chunk(chunk.id);
        match self {
            Self::Push => {
                if remote.has_verified(key, chunk.id, u64::from(chunk.bytes))? { return Ok(false); }
                let bytes = store.chunk_object(chunk.id, MAX_CHUNK_BYTES, Some(chunk.bytes))?;
                remote.install(key, chunk.id, &bytes)?;
            }
            Self::Pull => {
                match store.chunk_object(chunk.id, MAX_CHUNK_BYTES, Some(chunk.bytes)) {
                    Ok(_) => return Ok(false),
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                let bytes = fetch(remote, key, chunk.id, chunk.bytes as usize)?;
                if bytes.len() != chunk.bytes as usize { return Err(invalid("remote chunk length mismatch")); }
                store.put_held(&bytes)?;
            }
        }
        Ok(true)
    }
}

fn fetch(remote: &impl ObjectBackend, key: BlobKey, id: ObjectId, maximum: usize) -> io::Result<Vec<u8>> {
    let bytes = remote.fetch(key, maximum)?;
    if bytes.len() > maximum || ObjectId::try_of(&bytes)? != id {
        return Err(invalid("remote typed object exceeds bounds or has wrong digest"));
    }
    Ok(bytes)
}

fn add_object(objects: &mut BTreeSet<ObjectId>, id: ObjectId, maximum: usize) -> io::Result<()> {
    if !objects.contains(&id) {
        if objects.len() >= maximum { return Err(invalid("typed transfer object budget exceeded")); }
        objects.insert(id);
    }
    Ok(())
}

/// Send verified chunks and recipes, then publish the authenticated typed
/// generation. Existing backend objects are checked under their exact keys.
pub fn push_chunked_generation(store: &Store, remote: &impl ObjectBackend, tip: ObjectId,
                               limits: GenerationLimits) -> io::Result<GenerationTransfer> {
    push_chunked_generations(store, remote, &[tip], limits).map(|done| done.counts).map_err(|error| error.error)
}

/// Restore verified chunks and recipes under a shared local mutation lease.
/// Interruptions can leave reusable children. The root is installed only
/// after every referenced recipe's canonical cuts, length and SHA are checked.
pub fn pull_chunked_generation(store: &Store, remote: &impl ObjectBackend, tip: ObjectId,
                               limits: GenerationLimits) -> io::Result<GenerationTransfer> {
    pull_chunked_generations(store, remote, &[tip], limits).map(|done| done.counts).map_err(|error| error.error)
}

/// Successful receipt for distinct roots in their first-occurrence order.
/// Metadata bytes cover every distinct root and recipe once. Logical bytes
/// cover each fully verified recipe once; repeated chunk rows still count
/// toward its complete-file length.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BatchTransfer {
    pub acknowledged_roots: Vec<ObjectId>,
    pub counts: GenerationTransfer,
    pub metadata_bytes: u64,
    pub logical_bytes: u64,
}

/// Roots acknowledged by this call before failure remain complete. An active
/// root may already exist or its final installation may have lost an
/// acknowledgement. Retry can verify and reuse any previously installed data.
#[derive(Debug)]
pub struct BatchError {
    pub acknowledged_roots: Vec<ObjectId>,
    pub active_root: Option<ObjectId>,
    pub error: io::Error,
}

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.active_root {
            Some(root) => write!(f, "typed transfer of {root} failed after {} acknowledged roots: {}",
                self.acknowledged_roots.len(), self.error),
            None => write!(f, "typed batch preflight failed: {}", self.error),
        }
    }
}

impl std::error::Error for BatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.error) }
}

impl From<io::Error> for BatchError {
    fn from(error: io::Error) -> Self { Self { acknowledged_roots: Vec::new(), active_root: None, error } }
}

/// Push an explicit ordered root set under shared transfer budgets. Each
/// root is acknowledged only after its closure has been verified and sent.
/// No cross-root publication transaction is implied.
pub fn push_chunked_generations(
    store: &Store, remote: &impl ObjectBackend, roots: &[ObjectId], limits: GenerationLimits,
) -> Result<BatchTransfer, BatchError> {
    transfer(Direction::Push, store, remote, roots, limits)
}

/// Pull an ordered root set into authoritative local objects. Shared recipes
/// are authenticated once and every distinct chunk is admitted at most once
/// for this batch. Canonical cut points and whole digests are checked for
/// each distinct recipe before any dependent root is acknowledged.
pub fn pull_chunked_generations(
    store: &Store, remote: &impl ObjectBackend, roots: &[ObjectId], limits: GenerationLimits,
) -> Result<BatchTransfer, BatchError> {
    transfer(Direction::Pull, store, remote, roots, limits)
}

struct Batch {
    limits: GenerationLimits,
    objects: BTreeSet<ObjectId>,
    verified_recipes: BTreeSet<ObjectId>,
    chunks: BTreeSet<ObjectId>,
    receipt: BatchTransfer,
}

impl Batch {
    fn recipe(&mut self, direction: Direction, store: &Store, remote: &impl ObjectBackend, id: ObjectId) -> io::Result<()> {
        if self.verified_recipes.contains(&id) { return Ok(()); }
        let cap = self.limits.closure;
        let key = BlobKey::ChunkRecipe(id);
        let room = cap.max_metadata_bytes - self.receipt.metadata_bytes;
        let maximum = room.min(ChunkRecipe::max_encoded_len(self.limits.chunks) as u64) as usize;
        let bytes = direction.metadata(store, remote, key, id, maximum)?;
        self.receipt.metadata_bytes += bytes.len() as u64;
        let recipe = ChunkRecipe::decode(&bytes, self.limits.chunks)?;
        if recipe.logical_bytes > cap.max_payload_bytes - self.receipt.logical_bytes {
            return Err(invalid("typed transfer logical payload budget exceeded"));
        }
        self.receipt.logical_bytes += recipe.logical_bytes;
        for &chunk in &recipe.chunks {
            add_object(&mut self.objects, chunk.id, cap.max_objects)?;
            if !self.chunks.insert(chunk.id) { continue; }
            let counts = &mut self.receipt.counts;
            if direction.chunk(store, remote, chunk)? {
                counts.copied_chunks += 1;
                counts.copied_chunk_bytes += u64::from(chunk.bytes);
            } else {
                counts.reused_chunks += 1;
            }
        }
        store.verify_chunk_stream(&recipe, io::sink())?;
        direction.publish(store, remote, key, id, &bytes)?;
        self.verified_recipes.insert(id);
        self.receipt.counts.payloads += 1;
        Ok(())
    }

    fn root(&mut self, direction: Direction, store: &Store, remote: &impl ObjectBackend, tip: ObjectId) -> io::Result<()> {
        let cap = self.limits.closure;
        let root_key = BlobKey::ChunkedGeneration(tip);
        // An eight-byte envelope wraps one full bounded manifest metadata table.
        let room = cap.max_metadata_bytes - self.receipt.metadata_bytes;
        let maximum = room.min((8 + manifest::MAX_BYTES) as u64) as usize;
        let root = direction.metadata(store, remote, root_key, tip, maximum)?;
        self.receipt.metadata_bytes += root.len() as u64;
        let mut recipes = BTreeSet::new();
        for row in ChunkedGeneration::decode(&root)?.entries() {
            if let Kind::Regular { recipe, .. } = row.kind {
                add_object(&mut self.objects, recipe, cap.max_objects)?;
                recipes.insert(recipe);
            }
        }
        for id in recipes { self.recipe(direction, store, remote, id)?; }
        direction.publish(store, remote, root_key, tip, &root)?;
        self.receipt.acknowledged_roots.push(tip);
        self.receipt.counts.generations += 1;
        Ok(())
    }
}

fn transfer(
    direction: Direction, store: &Store, remote: &impl ObjectBackend, roots: &[ObjectId], limits: GenerationLimits,
) -> Result<BatchTransfer, BatchError> {
    store.chunk_local()?;
    limits.chunks.validate()?;
    let cap = limits.closure;
    if roots.len() > cap.max_roots.min(256) { return Err(invalid("typed transfer root budget exceeded").into()); }
    let distinct: BTreeSet<_> = roots.iter().copied().collect();
    // Full typed envelopes consume one history step each. Check the known
    // minimum object count before writing the first child.
    if distinct.len() > cap.max_history_steps || distinct.len() > cap.max_objects {
        return Err(invalid("typed transfer root budget exhausted").into());
    }
    let _lease = store.mutation_lease()?;
    let mut batch = Batch {
        limits, objects: distinct, verified_recipes: BTreeSet::new(), chunks: BTreeSet::new(),
        receipt: BatchTransfer::default(),
    };
    for &tip in roots {
        if batch.receipt.acknowledged_roots.contains(&tip) { continue; }
        if let Err(error) = batch.root(direction, store, remote, tip) {
            return Err(BatchError { acknowledged_roots: batch.receipt.acknowledged_roots, active_root: Some(tip), error });
        }
    }
    Ok(batch.receipt)
}

#[cfg(test)]
mod tests;
