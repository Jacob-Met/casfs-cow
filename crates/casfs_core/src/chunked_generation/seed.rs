//! Authoritative metadata seeding and explicit promotion to a self-contained local generation.
use super::{invalid, ChunkedGeneration, Kind, MAX_BYTES};
use crate::{pack::fastcdc::{ChunkRecipe, ChunkRef}, remote::GenerationLimits, ObjectId, Store};
use std::{collections::BTreeSet, io};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeededMetadata {
    pub generation: ObjectId,
    pub recipes: usize,
    pub retained_objects: usize,
    pub metadata_bytes: u64,
    /// Sum of logical file sizes, counted once per distinct recipe.
    pub logical_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MaterializedGeneration {
    pub verified_recipes: usize,
    pub copied_chunks: usize,
    pub copied_chunk_bytes: u64,
    pub reused_chunks: usize,
    pub reused_chunk_bytes: u64,
}

fn add(objects: &mut BTreeSet<ObjectId>, id: ObjectId, maximum: usize) -> io::Result<()> {
    if !objects.contains(&id) {
        if objects.len() >= maximum { return Err(invalid("typed metadata object budget exceeded")); }
        objects.insert(id);
    }
    Ok(())
}

// Keep the caller's source/destination leases across this traversal. Metadata
// always comes from local objects, even when the source has an attached tier.
fn walk(
    store: &Store, tip: ObjectId, limits: GenerationLimits,
    mut recipe_action: impl FnMut(ObjectId, &[u8], &ChunkRecipe) -> io::Result<()>,
) -> io::Result<(Vec<u8>, SeededMetadata)> {
    store.typed_access()?;
    limits.chunks.validate()?;
    let cap = limits.closure;
    if cap.max_roots == 0 || cap.max_history_steps == 0 { return Err(invalid("typed metadata root budget exhausted")); }
    let mut objects = BTreeSet::new();
    add(&mut objects, tip, cap.max_objects)?;
    let root = store.chunk_object(tip, cap.max_metadata_bytes.min(MAX_BYTES as u64) as usize, None)?;
    let mut recipes = BTreeSet::new();
    for entry in ChunkedGeneration::decode(&root)?.entries() {
        if let Kind::Regular { recipe, .. } = entry.kind {
            add(&mut objects, recipe, cap.max_objects)?;
            recipes.insert(recipe);
        }
    }
    let mut report = SeededMetadata { generation: tip, recipes: recipes.len(), retained_objects: 0,
        metadata_bytes: root.len() as u64, logical_bytes: 0 };
    for id in recipes {
        let room = cap.max_metadata_bytes - report.metadata_bytes;
        let maximum = room.min(ChunkRecipe::max_encoded_len(limits.chunks) as u64) as usize;
        let bytes = store.chunk_object(id, maximum, None)?;
        let recipe = ChunkRecipe::decode(&bytes, limits.chunks)?;
        if recipe.logical_bytes > cap.max_payload_bytes - report.logical_bytes {
            return Err(invalid("typed generation logical size exceeds budget"));
        }
        report.metadata_bytes += bytes.len() as u64;
        report.logical_bytes += recipe.logical_bytes;
        for chunk in &recipe.chunks { add(&mut objects, chunk.id, cap.max_objects)?; }
        recipe_action(id, &bytes, &recipe)?;
    }
    report.retained_objects = objects.len();
    Ok((root, report))
}

/// Copy authenticated recipes and the full envelope into authoritative target
/// storage. The root is installed last. This operation never reads payloads or
/// fills a cache tier; logical sizes and complete-content digests remain claims.
pub fn seed_chunked_metadata(
    source: &Store, target: &Store, tip: ObjectId, limits: GenerationLimits,
) -> io::Result<SeededMetadata> {
    target.typed_access()?;
    let _source = source.mutation_lease()?;
    let _target = target.mutation_lease()?;
    let (root, report) = walk(source, tip, limits, |id, bytes, _| {
        if target.put_held(bytes)? != id { return Err(invalid("seeded recipe digest changed")); }
        Ok(())
    })?;
    if target.put_held(&root)? != tip { return Err(invalid("seeded generation digest changed")); }
    Ok(report)
}

fn promote_chunk(source: &Store, local: &Store, chunk: ChunkRef, counts: &mut MaterializedGeneration) -> io::Result<()> {
    match local.local_object(chunk.id) {
        Ok(object) => {
            // The full local stream is authenticated immediately after the
            // recipe's chunks are present. No catalog entry is trusted as data.
            if object.len() != u64::from(chunk.bytes) { return Err(invalid("local promotion chunk length mismatch")); }
            counts.reused_chunks += 1;
            counts.reused_chunk_bytes += u64::from(chunk.bytes);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let bytes = source.typed_payload(chunk)?.bytes(chunk)?;
            if local.put_held(&bytes)? != chunk.id { return Err(invalid("promoted chunk digest changed")); }
            counts.copied_chunks += 1;
            counts.copied_chunk_bytes += u64::from(chunk.bytes);
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Make every referenced payload independently available in the authoritative
/// store. Only missing distinct chunks are promoted. Verify each complete
/// logical file from local chunks with origin access disabled. An error leaves
/// complete reusable chunks and does not publish a ref. Keep the caller's
/// outer mutation lease through subsequent ref publication.
pub fn materialize_chunked_generation(
    store: &Store, tip: ObjectId, limits: GenerationLimits,
) -> io::Result<MaterializedGeneration> {
    store.typed_access()?;
    let _lease = store.mutation_lease()?;
    let mut local = store.clone();
    local.origin = None;
    let mut seen = BTreeSet::new();
    let mut counts = MaterializedGeneration::default();
    walk(&local, tip, limits, |_, _, recipe| {
        for &chunk in &recipe.chunks {
            if seen.insert(chunk.id) { promote_chunk(store, &local, chunk, &mut counts)?; }
        }
        local.verify_chunk_stream(recipe, io::sink())?;
        counts.verified_recipes += 1;
        Ok(())
    })?;
    // A reused canonical name may have just become visible to another
    // cooperating writer. Make all local names durable before a ref can seal.
    local.sync_dir()?;
    Ok(counts)
}
