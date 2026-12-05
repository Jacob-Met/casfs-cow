//! Transfer the complete V1 ancestry, including payloads deleted in a later
//! delta. A root's raw metadata is published last. Chunk names are reusable
//! across files, roots, interrupted calls and distinct processes.
use super::{backend::{BlobKey, ObjectBackend}, invalid};
use crate::{
    closure, manifest::{self, resolve_history, EntryKind},
    pack::fastcdc::{ChunkLimits, ChunkRecipe, MAX_CHUNK_BYTES},
    ObjectId, Store,
};
use std::{collections::BTreeSet, io::{self, ErrorKind}, rc::Rc};

#[derive(Clone, Copy, Debug, Default)]
pub struct GenerationLimits {
    pub closure: closure::Limits,
    pub chunks: ChunkLimits,
}

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenerationTransfer {
    pub generations: usize,
    pub payloads: usize,
    pub copied_chunks: u64,
    pub copied_chunk_bytes: u64,
    pub reused_chunks: u64,
}

fn install(remote: &impl ObjectBackend, key: BlobKey, sha: ObjectId, bytes: &[u8]) -> io::Result<()> {
    if !remote.has_verified(key, sha, bytes.len() as u64)? {
        remote.install(key, sha, bytes)?;
    }
    Ok(())
}

fn charge(room: &mut u64, size: u64) -> io::Result<()> {
    *room = room.checked_sub(size).ok_or_else(|| invalid("generation transfer byte budget exhausted"))?;
    Ok(())
}

fn push_payload(
    store: &Store, remote: &impl ObjectBackend, id: ObjectId, limits: ChunkLimits,
    counts: &mut GenerationTransfer,
) -> io::Result<()> {
    let file = store.open_verified(id)?;
    let (_, recipe) = store.put_chunked(file, limits)?;
    if recipe.content != id { return Err(invalid("changed file during push")); }
    let mut unique = BTreeSet::new();
    for chunk in &recipe.chunks {
        if !unique.insert(chunk.id) { continue; }
        let key = BlobKey::Chunk(chunk.id);
        if remote.has_verified(key, chunk.id, u64::from(chunk.bytes))? {
            counts.reused_chunks += 1;
        } else {
            let bytes = store.chunk_object(chunk.id, MAX_CHUNK_BYTES, Some(chunk.bytes))?;
            remote.install(key, chunk.id, &bytes)?;
            counts.copied_chunks += 1;
            counts.copied_chunk_bytes += u64::from(chunk.bytes);
        }
    }
    let bytes = recipe.encode()?;
    install(remote, BlobKey::Recipe(id), ObjectId::try_of(&bytes)?, &bytes)
}

/// Verify the local closure, send missing chunks, then publish generation
/// metadata in ancestry order. Locally generated chunks remain reusable.
pub fn push_generation(
    store: &Store, remote: &impl ObjectBackend, tip: ObjectId, limits: GenerationLimits,
) -> io::Result<GenerationTransfer> {
    store.chunk_local()?;
    limits.chunks.validate()?;
    let _guard = store.mutation_lease()?;
    let report = closure::inspect_with_limits(store, &[tip], true, limits.closure)?;
    if !report.data_verified {
        return Err(io::Error::new(ErrorKind::InvalidData,
            report.issues.first().map(|i| i.message.as_str()).unwrap_or("incomplete local generation").to_owned()));
    }
    let history = manifest::Manifest::load_bounded(store, tip, Default::default())?;
    let mut counts = GenerationTransfer { generations: history.generations.len(), payloads: report.payloads.len(), ..Default::default() };
    for id in report.payloads {
        if store.local_object_len_unverified(id)? > limits.chunks.max_bytes {
            return Err(invalid("generation payload exceeds chunk byte limit"));
        }
        push_payload(store, remote, id, limits.chunks, &mut counts)?;
    }
    for id in history.generations.into_iter().rev() {
        let bytes = store.get(id)?;
        install(remote, BlobKey::Generation(id), id, &bytes)?;
    }
    Ok(counts)
}

fn pull_payload(
    store: &Store, remote: &impl ObjectBackend, id: ObjectId, cap: ChunkLimits,
    room: &mut u64, counts: &mut GenerationTransfer,
) -> io::Result<()> {
    match store.local_object(id) {
        Ok(blob) => {
            if blob.len() > cap.max_bytes { return Err(invalid("local payload exceeds transfer limit")); }
            charge(room, blob.len())?;
            blob.read(id, io::sink())?;
            return Ok(());
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let encoded = remote.fetch(BlobKey::Recipe(id), ChunkRecipe::max_encoded_len(cap))?;
    let recipe = ChunkRecipe::decode(&encoded, cap)?;
    if recipe.content != id { return Err(invalid("remote recipe names a different payload")); }
    charge(room, recipe.logical_bytes)?;
    let mut unique = BTreeSet::new();
    for chunk in &recipe.chunks {
        if !unique.insert(chunk.id) { continue; }
        match store.chunk_object(chunk.id, MAX_CHUNK_BYTES, Some(chunk.bytes)) {
            Ok(_) => { counts.reused_chunks += 1; }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let bytes = remote.fetch(BlobKey::Chunk(chunk.id), chunk.bytes as usize)?;
                if bytes.len() != chunk.bytes as usize || ObjectId::try_of(&bytes)? != chunk.id {
                    return Err(invalid("remote chunk digest or length mismatch"));
                }
                store.put_held(&bytes)?;
                counts.copied_chunks += 1;
                counts.copied_chunk_bytes += u64::from(chunk.bytes);
            }
            Err(e) => return Err(e),
        }
    }
    // Verify boundaries and the complete logical hash before publishing either
    // the logical object or the authenticated recipe to the local namespace.
    let (pending, mut file) = crate::Pending::create(&store.root, "pull-chunks")?;
    store.verify_chunk_stream(&recipe, &mut file)?;
    store.install(id, pending, file)?;
    store.put_held(&encoded)?;
    Ok(())
}

/// Authenticate generation metadata by the requested tip and each parent ID.
/// Derive the object roster from decoded manifests, never from remote listings.
pub fn pull_generation(
    store: &Store, remote: &impl ObjectBackend, tip: ObjectId, limits: GenerationLimits,
) -> io::Result<GenerationTransfer> {
    store.chunk_local()?;
    limits.chunks.validate()?;
    let _guard = store.mutation_lease()?;
    let cap = limits.closure;
    if cap.max_roots == 0 { return Err(invalid("no generation roots allowed")); }
    let mut room = cap.max_metadata_bytes;
    let mut metadata = Vec::new();
    let mut payloads = BTreeSet::new();
    resolve_history(tip, |id| {
        if metadata.len() >= cap.max_history_steps.min(cap.max_objects) { return Err(invalid("generation history budget exhausted")); }
        let max = room.min(manifest::MAX_BYTES as u64) as usize;
        let bytes = match store.local_object(id) {
            Ok(blob) => {
                if blob.len() > max as u64 { return Err(invalid("generation metadata exceeds budget")); }
                let mut bytes = Vec::new();
                blob.read(id, &mut bytes)?;
                bytes
            }
            Err(e) if e.kind() == ErrorKind::NotFound => remote.fetch(BlobKey::Generation(id), max)?,
            Err(e) => return Err(e),
        };
        if bytes.len() > max || ObjectId::try_of(&bytes)? != id { return Err(invalid("remote generation metadata mismatch")); }
        charge(&mut room, bytes.len() as u64)?;
        let bytes = Rc::new(bytes);
        metadata.push((id, Rc::clone(&bytes)));
        Ok(bytes)
    }, |_, manifest| {
        for entry in manifest.entries() {
            if let EntryKind::Regular { id, .. } = entry.kind {
                payloads.insert(id);
                if payloads.len() > cap.max_objects { return Err(invalid("generation payload count exceeds budget")); }
            }
        }
        Ok(())
    }).map_err(|(_, e)| e)?;
    let count = payloads.len() + metadata.iter().filter(|(id, _)| !payloads.contains(id)).count();
    if count > cap.max_objects { return Err(invalid("generation object count exceeds budget")); }
    let mut counts = GenerationTransfer { generations: metadata.len(), payloads: payloads.len(), ..Default::default() };
    let mut room = cap.max_payload_bytes;
    for id in payloads {
        pull_payload(store, remote, id, limits.chunks, &mut room, &mut counts)?;
    }
    for (_, bytes) in metadata.into_iter().rev() { store.put_held(&bytes)?; }
    Ok(counts)
}
