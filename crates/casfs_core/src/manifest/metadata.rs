//! Eager, authenticated V1 metadata loading with caller-supplied byte limits.
use super::{delta, invalid, Manifest, MAX_BYTES};
use crate::{ObjectId, Store};
use std::{io, rc::Rc};

/// Inclusive encoded-byte limits for one complete, local generation traversal.
/// The format's 64 MiB per object and 128 MiB per history remain hard ceilings.
/// These count encoded input bytes, not decoded Rust data structure overhead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MetadataReadLimits {
    pub max_object_bytes: u64,
    pub max_history_bytes: u64,
}

impl Default for MetadataReadLimits {
    fn default() -> Self {
        Self {
            max_object_bytes: MAX_BYTES as u64,
            max_history_bytes: delta::MAX_CHAIN_BYTES as u64,
        }
    }
}

/// An authenticated generation with the metadata objects used to produce it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadedMetadata {
    pub manifest: Manifest,
    /// Exactly one ID per authenticated metadata object, requested tip first.
    pub generations: Vec<ObjectId>,
    /// Sum of the encoded lengths of these objects; excludes regular payloads.
    pub encoded_bytes: u64,
}

pub(super) struct ReadBudget {
    per_object: u64,
    remaining: u64,
}

impl ReadBudget {
    pub(super) fn new(requested: MetadataReadLimits) -> Self {
        let hard = MetadataReadLimits::default();
        Self {
            per_object: requested.max_object_bytes.min(hard.max_object_bytes),
            remaining: requested.max_history_bytes.min(hard.max_history_bytes),
        }
    }

    pub(super) fn read(&mut self, store: &Store, id: ObjectId) -> io::Result<Rc<Vec<u8>>> {
        // Metadata seeding and mounting require locally available generation
        // objects. In particular, never consult an attached payload origin.
        let object = store.local_object(id)?;
        let size = object.len();
        if size > self.per_object {
            return Err(invalid("metadata object exceeds encoded byte limit"));
        }
        self.remaining = self
            .remaining
            .checked_sub(size)
            .ok_or_else(|| invalid("metadata history exceeds aggregate byte limit"))?;
        let mut bytes = Vec::new();
        let capacity =
            usize::try_from(size).map_err(|_| invalid("metadata size exceeds address space"))?;
        bytes
            .try_reserve_exact(capacity)
            .map_err(io::Error::other)?;
        object.read(id, &mut bytes)?;
        Ok(Rc::new(bytes))
    }
}

impl Manifest {
    /// Resolve the complete manifest under explicit encoded-byte budgets.
    ///
    /// Before reading or reserving a buffer for each metadata object's body,
    /// check its descriptor length against both remaining limits. Exceeding a
    /// limit returns InvalidData. Missing local metadata returns NotFound.
    /// Successful reads validate the complete content hashes, canonical
    /// structure, parent relationships, hardlink topology, and V1 depth limits.
    pub fn load_bounded(
        store: &Store,
        id: ObjectId,
        limits: MetadataReadLimits,
    ) -> io::Result<LoadedMetadata> {
        delta::load_with_limits(store, id, limits).map(LoadedMetadata::from)
    }
}
