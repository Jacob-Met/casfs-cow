//! Positional access to an explicitly named, immutable FastCDC recipe.
use super::{source::Payload, ChunkLimits, ChunkRecipe, ChunkRef, MAX_CHUNK_BYTES};
use crate::{pack::LocalObject, ObjectId, Store};
use std::{fs::File, io::{self, ErrorKind, Read, Seek, SeekFrom, Write}};

/// Authenticated recipe metadata and an exclusive end offset for each chunk.
/// Opening this index does not read chunk payloads. The recipe's stated whole
/// content ID becomes verified only after a successful `verify_content`.
pub struct ChunkIndex {
    id: ObjectId,
    recipe: ChunkRecipe,
    ends: Vec<u64>,
}

/// A bounded part of a single authenticated chunk. An FD exposes the entire
/// chunk; reply builders must honor this span's length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkSpan {
    chunk: ChunkRef,
    pub logical_offset: u64,
    pub chunk_offset: u64,
    pub length: u64,
}

impl ChunkSpan {
    pub fn chunk(&self) -> ChunkRef { self.chunk }

    fn validate(&self) -> io::Result<()> {
        let size = u64::from(self.chunk.bytes);
        if size > MAX_CHUNK_BYTES as u64 || self.chunk_offset >= size
            || self.length == 0 || self.length > size - self.chunk_offset
        {
            return Err(io::Error::new(ErrorKind::InvalidInput, "span outside immutable chunk"));
        }
        Ok(())
    }

    /// Read and authenticate the entire backing chunk in a private buffer,
    /// bounded by MAX_CHUNK_BYTES. Both loose and packed storage hash the
    /// bytes delivered in the buffer and check the recipe's expected length.
    /// Select the requested portion using this span's chunk_offset and length.
    pub fn read_verified(&self, store: &Store) -> io::Result<Vec<u8>> {
        self.object(store)?.bytes(self.chunk)
    }

    fn object(&self, store: &Store) -> io::Result<Payload> {
        self.validate()?;
        store.typed_payload(self.chunk)
    }

    fn positioned_file(&self, object: Payload) -> io::Result<File> {
        let mut file = object.file(self.chunk)?;
        file.seek(SeekFrom::Start(self.chunk_offset))?;
        Ok(file)
    }

    /// Open the verified chunk read-only and position the FD at the span start.
    /// Loose chunks preserve their original inode. Packed chunks use the
    /// store's bounded verified snapshot, at most MAX_CHUNK_BYTES per chunk.
    pub fn open(&self, store: &Store) -> io::Result<File> {
        self.positioned_file(self.object(store)?)
    }
    /// Copy this range through the same verified loose, packed or resident path.
    pub(super) fn copy_to(&self, store: &Store, mut output: impl Write) -> io::Result<()> {
        match self.object(store)? {
            object @ (Payload::Local(LocalObject::Loose(..)) | Payload::Resident(_)) => {
                let file = self.positioned_file(object)?;
                let n = io::copy(&mut file.take(self.length), &mut output)?;
                if n != self.length {
                    return Err(io::Error::new(ErrorKind::UnexpectedEof, "short verified chunk span"));
                }
            }
            Payload::Local(LocalObject::Packed(reader, size)) => {
                let bytes = reader.get(self.chunk.id, size)?;
                let start = self.chunk_offset as usize;
                output.write_all(&bytes[start..start + self.length as usize])?;
            }
        }
        Ok(())
    }

}

impl ChunkIndex {
    pub fn open(store: &Store, recipe_id: ObjectId, limits: ChunkLimits) -> io::Result<Self> {
        let recipe = store.load_chunk_recipe(recipe_id, limits)?;
        let mut ends = Vec::new();
        ends.try_reserve_exact(recipe.chunks.len()).map_err(io::Error::other)?;
        let mut offset = 0;
        for chunk in &recipe.chunks {
            // The decoder verifies the sum against the bounded logical length.
            offset += u64::from(chunk.bytes);
            ends.push(offset);
        }
        Ok(Self { id: recipe_id, recipe, ends })
    }

    pub fn recipe_id(&self) -> ObjectId { self.id }

    pub fn recipe(&self) -> &ChunkRecipe { &self.recipe }

    /// Return exactly the intersections with [offset, offset + length), clamped
    /// to EOF. Locating the range is logarithmic; iteration visits only hits.
    pub fn spans(&self, offset: u64, length: u64) -> impl ExactSizeIterator<Item = ChunkSpan> + '_ {
        let end = offset.saturating_add(length).min(self.recipe.logical_bytes);
        let first = self.ends.partition_point(|&chunk_end| chunk_end <= offset);
        let past = if offset >= end {
            first
        } else {
            self.ends.partition_point(|&chunk_end| chunk_end < end) + 1
        };
        (first..past).map(move |i| {
            let chunk = self.recipe.chunks[i];
            let chunk_end = self.ends[i];
            let chunk_start = chunk_end - u64::from(chunk.bytes);
            let logical_offset = offset.max(chunk_start);
            ChunkSpan {
                chunk, logical_offset, chunk_offset: logical_offset - chunk_start,
                length: end.min(chunk_end) - logical_offset,
            }
        })
    }

    /// Stream the requested range. Each complete source chunk is verified
    /// before emitting any of its bytes. A later error may leave an already
    /// verified prefix in the destination. Loose objects use the verified FD
    /// copy path, which can transfer directly into a file. Packed range copies
    /// verify into one bounded buffer to avoid staging single-chunk files.
    pub fn read_to(&self, store: &Store, offset: u64, length: u64, mut output: impl Write) -> io::Result<u64> {
        let mut total = 0;
        for span in self.spans(offset, length) {
            span.copy_to(store, &mut output)?;
            total += span.length;
        }
        Ok(total)
    }

    /// Verify every chunk, canonical cut point, logical length and whole-file
    /// SHA-256, without installing or restoring a whole-file object.
    pub fn verify_content(&self, store: &Store) -> io::Result<ObjectId> {
        store.typed_access()?;
        store.verify_chunk_stream(&self.recipe, io::sink())?;
        Ok(self.recipe.content)
    }
}
