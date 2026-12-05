//! Content-defined chunk recipes for local CAS stores. See Xia et al., USENIX
//! ATC 2016, for FastCDC's Gear cut-point skipping and normalized masks.
//! The Gear table and wire format are fixed by CASFS profile 1.
mod ranges;
mod readahead;
mod source;
pub use ranges::{ChunkIndex, ChunkSpan};
pub use readahead::{ChunkReadAhead, ReadAheadBudget, ReadAheadBudgetLimits, ReadAheadBudgetStats, ReadAheadLimits, ReadAheadStats};

use crate::{digest::IncrementalHash, ObjectId, Pending, Store};
use std::{collections::HashSet, io::{self, ErrorKind, Read, Write}};

pub const MIN_CHUNK_BYTES: usize = 8 << 10;
pub const TARGET_CHUNK_BYTES: usize = 32 << 10;
pub const MAX_CHUNK_BYTES: usize = 128 << 10;
const MAX_LOGICAL_BYTES: u64 = 64 << 30;
const MAX_CHUNKS: u32 = 1 << 20;
const MAGIC: &[u8; 8] = b"CASFSCD1";
const HEADER: usize = 56;
const ROW: usize = 36;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkLimits {
    pub max_bytes: u64,
    pub max_chunks: u32,
}

impl Default for ChunkLimits {
    fn default() -> Self {
        Self { max_bytes: 1 << 30, max_chunks: 1 << 17 }
    }
}

impl ChunkLimits {
    pub(crate) fn validate(self) -> io::Result<()> {
        if self.max_bytes > MAX_LOGICAL_BYTES || self.max_chunks > MAX_CHUNKS {
            return Err(io::Error::new(ErrorKind::InvalidInput, "unsupported chunk limits"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkRef {
    pub id: ObjectId,
    pub bytes: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkRecipe {
    pub content: ObjectId,
    pub logical_bytes: u64,
    pub chunks: Vec<ChunkRef>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChunkTransfer {
    pub copied_chunks: u32,
    pub copied_bytes: u64,
    pub reused_chunks: u32,
    pub reused_bytes: u64,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

// A SplitMix64 stream from state zero fixes this profile's Gear table.
// Integrity checks use SHA-256 independently of this rolling fingerprint.
const fn gear_table() -> [u64; 256] {
    let mut table = [0; 256];
    let mut state = 0u64;
    let mut i = 0;
    while i < table.len() {
        state = state.wrapping_add(0x9e3779b97f4a7c15);
        let mut x = state;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
        table[i] = x ^ (x >> 31);
        i += 1;
    }
    table
}
const GEAR: [u64; 256] = gear_table();

#[derive(Default)]
struct Splitter {
    len: usize,
    fingerprint: u64,
}

impl Splitter {
    /// Consume up to the first cut. The triggering byte belongs to this chunk.
    fn consume(&mut self, input: &[u8]) -> (usize, bool) {
        let skip = MIN_CHUNK_BYTES.saturating_sub(self.len).min(input.len());
        self.len += skip;
        for (offset, &byte) in input[skip..].iter().enumerate() {
            self.len += 1;
            self.fingerprint = (self.fingerprint << 1).wrapping_add(GEAR[byte as usize]);
            let mask = if self.len <= TARGET_CHUNK_BYTES { 0xffff } else { 0x3fff };
            if self.fingerprint & mask == 0 || self.len == MAX_CHUNK_BYTES {
                return (skip + offset + 1, true);
            }
        }
        (input.len(), false)
    }
}

impl ChunkRecipe {
    pub(crate) fn max_encoded_len(limits: ChunkLimits) -> usize { HEADER + ROW * limits.max_chunks as usize }

    pub(crate) fn valid_encoded_len(bytes: usize, limits: ChunkLimits) -> bool {
        let Some(rows) = bytes.checked_sub(HEADER) else { return false; };
        rows % ROW == 0 && rows / ROW <= limits.max_chunks as usize
    }

    pub(crate) fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        out.try_reserve_exact(HEADER + ROW * self.chunks.len()).map_err(io::Error::other)?;
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.logical_bytes.to_be_bytes());
        out.extend_from_slice(&self.content.0);
        for chunk in &self.chunks {
            out.extend_from_slice(&chunk.bytes.to_be_bytes());
            out.extend_from_slice(&chunk.id.0);
        }
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8], limits: ChunkLimits) -> io::Result<Self> {
        let view = RecipeRows::decode(bytes, limits)?;
        let mut chunks = Vec::new();
        chunks.try_reserve_exact(view.rows.len() / ROW).map_err(io::Error::other)?;
        chunks.extend(view.chunks());
        Ok(Self { content: view.content, logical_bytes: view.logical_bytes, chunks })
    }
}

/// Retention scans validated wire rows without allocating an owned chunk vector.
pub(crate) struct RecipeRows<'a> {
    rows: &'a [u8],
    pub(crate) logical_bytes: u64,
    content: ObjectId,
}

impl<'a> RecipeRows<'a> {
    fn decode(bytes: &'a [u8], limits: ChunkLimits) -> io::Result<Self> {
        if bytes.len() < HEADER || &bytes[..8] != MAGIC || bytes[8..12] != 1u32.to_be_bytes() {
            return Err(invalid("invalid chunk recipe header or profile"));
        }
        let count = u32::from_be_bytes(bytes[12..16].try_into().unwrap());
        let logical_bytes = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        if count > limits.max_chunks || logical_bytes > limits.max_bytes
            || bytes.len() != HEADER + ROW * count as usize
        {
            return Err(invalid("chunk recipe exceeds bounds or has inconsistent length"));
        }
        let rows = &bytes[HEADER..];
        let mut total = 0u64;
        for (i, row) in rows.chunks_exact(ROW).enumerate() {
            let len = u32::from_be_bytes(row[..4].try_into().unwrap());
            if len == 0 || len as usize > MAX_CHUNK_BYTES
                || (i + 1 < count as usize && len as usize <= MIN_CHUNK_BYTES)
            {
                return Err(invalid("invalid length in chunk recipe"));
            }
            total += u64::from(len);
        }
        let content = ObjectId(bytes[24..HEADER].try_into().unwrap());
        if total != logical_bytes || (count == 0 && content != ObjectId::try_of(&[])?) {
            return Err(invalid("inconsistent chunk recipe content"));
        }
        Ok(Self { content, logical_bytes, rows })
    }

    pub(crate) fn verify_content(&self, store: &Store) -> io::Result<()> {
        store.verify_chunk_rows(self.content, self.logical_bytes, self.chunks(), io::sink())
    }

    pub(crate) fn chunks(&self) -> impl ExactSizeIterator<Item = ChunkRef> + '_ {
        self.rows.chunks_exact(ROW).map(|row| ChunkRef {
            bytes: u32::from_be_bytes(row[..4].try_into().unwrap()),
            id: ObjectId(row[4..].try_into().unwrap()),
        })
    }
}

impl Store {
    pub(crate) fn chunk_local(&self) -> io::Result<()> {
        if self.origin_enabled() {
            return Err(io::Error::new(ErrorKind::Unsupported, "chunk operation requires a local store"));
        }
        Ok(())
    }

    pub(crate) fn chunk_object(&self, id: ObjectId, max: usize, expected: Option<u32>) -> io::Result<Vec<u8>> {
        let object = self.local_object(id)?;
        let size = object.len();
        if size > max as u64 || expected.is_some_and(|n| u64::from(n) != size) {
            return Err(invalid("chunk object length outside bounds"));
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size as usize).map_err(io::Error::other)?;
        object.read(id, &mut bytes)?;
        Ok(bytes)
    }

    /// Ingest a byte stream. Raw I/O boundaries do not influence cut points.
    /// Complete chunks can survive a later error; only success installs the recipe.
    pub fn put_chunked(&self, mut input: impl Read, limits: ChunkLimits) -> io::Result<(ObjectId, ChunkRecipe)> {
        limits.validate()?;
        self.typed_access()?;
        let _lease = self.mutation_lease()?;
        let mut hash = IncrementalHash::new()?;
        let mut logical = 0u64;
        let mut reused = false;
        let mut chunks = Vec::new();
        let mut chunk = Vec::new();
        chunk.try_reserve_exact(MAX_CHUNK_BYTES).map_err(io::Error::other)?;
        let mut splitter = Splitter::default();
        let mut buffer = [0u8; 32 << 10];
        loop {
            // At most one lookahead byte beyond the caller's logical budget.
            let room = (limits.max_bytes - logical + 1).min(buffer.len() as u64) as usize;
            let size = match input.read(&mut buffer[..room]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if size > room { return Err(invalid("input reader returned an invalid length")); }
            logical += size as u64;
            if logical > limits.max_bytes {
                return Err(invalid("stream exceeds chunked logical byte budget"));
            }
            hash.update(&buffer[..size])?;
            let mut rest = &buffer[..size];
            while !rest.is_empty() {
                let (n, cut) = splitter.consume(rest);
                chunk.extend_from_slice(&rest[..n]);
                rest = &rest[n..];
                if cut {
                    reused |= self.finish_chunk(&mut chunks, &mut chunk, limits)?;
                    splitter = Splitter::default();
                }
            }
        }
        if !chunk.is_empty() {
            reused |= self.finish_chunk(&mut chunks, &mut chunk, limits)?;
        }
        let (content, logical_bytes) = hash.finish()?;
        let recipe = ChunkRecipe { content, logical_bytes, chunks };
        // All loose chunks share a directory, and our mutation lease still
        // excludes GC and compaction. One barrier covers every verified hit,
        // including names that concurrent writers have just published.
        if reused { self.sync_dir()?; }
        let id = self.put_held(&recipe.encode()?)?;
        Ok((id, recipe))
    }

    fn finish_chunk(&self, chunks: &mut Vec<ChunkRef>, data: &mut Vec<u8>, limits: ChunkLimits) -> io::Result<bool> {
        if chunks.len() >= limits.max_chunks as usize {
            return Err(invalid("stream exceeds chunk count budget"));
        }
        chunks.try_reserve(1).map_err(io::Error::other)?;
        let (id, reused) = self.verify_or_install_held(data)?;
        chunks.push(ChunkRef { id, bytes: data.len() as u32 });
        data.clear();
        Ok(reused)
    }

    /// Authenticate the bounded recipe. Transfer and reassembly check payloads.
    pub fn load_chunk_recipe(&self, id: ObjectId, limits: ChunkLimits) -> io::Result<ChunkRecipe> {
        ChunkRecipe::decode(&self.chunk_recipe_bytes(id, limits, u64::MAX)?, limits)
    }

    fn chunk_recipe_bytes(&self, id: ObjectId, limits: ChunkLimits, metadata_budget: u64) -> io::Result<Vec<u8>> {
        limits.validate()?;
        self.typed_access()?;
        let maximum = ChunkRecipe::max_encoded_len(limits)
            .min(usize::try_from(metadata_budget).unwrap_or(usize::MAX));
        self.chunk_object(id, maximum, None)
    }

    /// Authenticate the recipe and validate every row before visiting its
    /// edges. Return the encoded-byte charge for this metadata object.
    pub(crate) fn visit_recipe_chunks(
        &self, id: ObjectId, limits: ChunkLimits, metadata_budget: u64,
        mut visit: impl FnMut(ChunkRef) -> io::Result<()>,
    ) -> io::Result<u64> {
        self.with_recipe_rows(id, limits, metadata_budget, |rows| {
            for chunk in rows.chunks() { visit(chunk)?; }
            Ok(())
        })
    }

    /// Keep the authenticated wire buffer alive for this callback. A graph verifier
    /// can check both outgoing edges and canonical content without loading the recipe twice.
    pub(crate) fn with_recipe_rows(
        &self, id: ObjectId, limits: ChunkLimits, metadata_budget: u64,
        inspect: impl FnOnce(&RecipeRows<'_>) -> io::Result<()>,
    ) -> io::Result<u64> {
        let bytes = self.chunk_recipe_bytes(id, limits, metadata_budget)?;
        inspect(&RecipeRows::decode(&bytes, limits)?)?;
        Ok(bytes.len() as u64)
    }

    /// Verified edges of an explicitly typed recipe, one per distinct stored
    /// chunk in first-use order. The whole content ID need not exist as a
    /// separate object until reassembly, so it is not a child edge.
    pub fn chunk_recipe_children(&self, id: ObjectId, limits: ChunkLimits) -> io::Result<Vec<ObjectId>> {
        let mut seen = HashSet::new();
        let mut children = Vec::new();
        self.visit_recipe_chunks(id, limits, u64::MAX, |chunk| {
            if !seen.contains(&chunk.id) {
                seen.try_reserve(1).map_err(io::Error::other)?;
                children.try_reserve(1).map_err(io::Error::other)?;
                seen.insert(chunk.id);
                children.push(chunk.id);
            }
            Ok(())
        })?;
        Ok(children)
    }

    pub(crate) fn verify_chunk_stream(&self, recipe: &ChunkRecipe, output: impl Write) -> io::Result<()> {
        self.verify_chunk_rows(recipe.content, recipe.logical_bytes, recipe.chunks.iter().copied(), output)
    }

    fn verify_chunk_rows(
        &self, content: ObjectId, logical_bytes: u64, chunks: impl ExactSizeIterator<Item = ChunkRef>,
        mut output: impl Write,
    ) -> io::Result<()> {
        let mut hash = IncrementalHash::new()?;
        let count = chunks.len();
        for (i, chunk) in chunks.enumerate() {
            let bytes = self.typed_payload(chunk)?.bytes(chunk)?;
            let (used, cut) = Splitter::default().consume(&bytes);
            if used != bytes.len() || (!cut && i + 1 < count) {
                return Err(invalid("noncanonical FastCDC boundary"));
            }
            hash.update(&bytes)?;
            output.write_all(&bytes)?;
        }
        let (actual, size) = hash.finish()?;
        if actual != content || size != logical_bytes {
            return Err(invalid("reassembled content digest or length mismatch"));
        }
        Ok(())
    }

    /// Materialize a normal loose object after checking chunks and whole-file SHA.
    /// A failure removes this call's private staging file.
    pub fn restore_chunked(&self, recipe_id: ObjectId, limits: ChunkLimits) -> io::Result<ObjectId> {
        limits.validate()?;
        self.chunk_local()?;
        let _lease = self.mutation_lease()?;
        let recipe = self.load_chunk_recipe(recipe_id, limits)?;
        let (pending, mut file) = Pending::create(&self.root, "restore-chunks")?;
        self.verify_chunk_stream(&recipe, &mut file)?;
        self.install(recipe.content, pending, file)?;
        Ok(recipe.content)
    }

    /// Copy missing distinct chunks between local stores, verifying receiver hits.
    /// A retry reuses complete chunks. Reverse the stores for the other direction.
    pub fn copy_chunked_from(&self, source: &Store, recipe_id: ObjectId, limits: ChunkLimits) -> io::Result<ChunkTransfer> {
        limits.validate()?;
        self.chunk_local()?;
        source.chunk_local()?;
        let _receiver = self.mutation_lease()?;
        let _source = source.mutation_lease()?;
        let recipe = source.load_chunk_recipe(recipe_id, limits)?;
        let mut seen = HashSet::new();
        seen.try_reserve(recipe.chunks.len()).map_err(io::Error::other)?;
        let mut transfer = ChunkTransfer::default();
        for chunk in &recipe.chunks {
            if !seen.insert(chunk.id) { continue; }
            match self.chunk_object(chunk.id, MAX_CHUNK_BYTES, Some(chunk.bytes)) {
                Ok(_) => {
                    transfer.reused_chunks += 1;
                    transfer.reused_bytes += u64::from(chunk.bytes);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    let data = source.chunk_object(chunk.id, MAX_CHUNK_BYTES, Some(chunk.bytes))?;
                    if self.put_held(&data)? != chunk.id {
                        return Err(invalid("copied chunk digest mismatch"));
                    }
                    transfer.copied_chunks += 1;
                    transfer.copied_bytes += u64::from(chunk.bytes);
                }
                Err(e) => return Err(e),
            }
        }
        self.verify_chunk_stream(&recipe, io::sink())?;
        if self.put_held(&recipe.encode()?)? != recipe_id {
            return Err(invalid("copied recipe differs from source"));
        }
        Ok(transfer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Cursor, path::PathBuf, sync::atomic::Ordering};

    struct Pair(PathBuf, Store, Store);
    impl Pair {
        fn new() -> io::Result<Self> {
            let id = crate::TEMP.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("casfs-cdc-{}-{id}", std::process::id()));
            fs::create_dir(&dir)?;
            fs::create_dir(dir.join("a"))?;
            fs::create_dir(dir.join("b"))?;
            Ok(Self(dir.clone(), Store::open(dir.join("a"))?, Store::open(dir.join("b"))?))
        }
    }
    impl Drop for Pair {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn range_index_matches_native_positional_reads_in_loose_and_packed_stores() -> io::Result<()> {
        use std::{io::Seek, os::unix::fs::FileExt};
        let pair = Pair::new()?;
        let mut bytes = vec![0xa5; 2 * MAX_CHUNK_BYTES];
        bytes.extend_from_slice(b"distinct tail");
        let native_path = pair.0.join("native");
        fs::write(&native_path, &bytes)?;
        let native = fs::File::open(native_path)?;
        let limits = ChunkLimits::default();
        let (id, recipe) = pair.1.put_chunked(&bytes[..], limits)?;
        let boundary = u64::from(recipe.chunks[0].bytes);
        assert_eq!(recipe.chunks.len(), 3);
        assert_eq!(recipe.chunks[0].id, recipe.chunks[1].id);
        let cap = ChunkLimits { max_bytes: recipe.logical_bytes - 1, ..limits };
        assert!(ChunkIndex::open(&pair.1, id, cap).is_err());
        for packed in [false, true] {
            if packed { pair.1.compact_loose(Default::default())?; }
            let index = ChunkIndex::open(&pair.1, id, limits)?;
            assert_eq!(index.recipe_id(), id);
            for (off, len) in [(0, 0), (boundary-3, 7), (2*boundary-7, 15),
                    (2*boundary, u64::MAX), (recipe.logical_bytes, 9), (u64::MAX, u64::MAX)] {
                let count = len.min(recipe.logical_bytes.saturating_sub(off)) as usize;
                let mut expected = vec![0; count];
                if count != 0 { native.read_exact_at(&mut expected, off)?; }
                let mut got = Vec::new();
                assert_eq!(index.read_to(&pair.1, off, len, &mut got)?, count as u64);
                assert_eq!(got, expected);
            }
            let span = index.spans(2*boundary-1, 2).next().unwrap();
            let chunk = span.read_verified(&pair.1)?;
            assert_eq!(chunk.len(), span.chunk().bytes as usize);
            assert_eq!(ObjectId::try_of(&chunk)?, span.chunk().id);
            let mut invalid_span = span;
            invalid_span.length = u64::MAX;
            assert_eq!(invalid_span.read_verified(&pair.1).unwrap_err().kind(), ErrorKind::InvalidInput);
            let mut f = span.open(&pair.1)?;
            assert_eq!(f.stream_position()?, span.chunk_offset);
            assert_eq!(index.verify_content(&pair.1)?, ObjectId::try_of(&bytes)?);
            assert_eq!(pair.1.get(recipe.content).unwrap_err().kind(), ErrorKind::NotFound);
        }
        Ok(())
    }

    #[test]
    fn range_authentication_is_local_to_selected_chunks() -> io::Result<()> {
        let pair = Pair::new()?;
        let limits = ChunkLimits::default();
        let mut data = vec![0xa5; MAX_CHUNK_BYTES];
        data.extend_from_slice(b"tail");
        let (_, mut recipe) = pair.1.put_chunked(&data[..], limits)?;
        recipe.content = ObjectId::try_of(b"unauthenticated whole claim")?;
        let id = pair.1.put(&recipe.encode()?)?;
        let index = ChunkIndex::open(&pair.1, id, limits)?;
        assert_eq!(index.verify_content(&pair.1).unwrap_err().kind(), ErrorKind::InvalidData);
        fs::remove_file(pair.1.path(recipe.chunks[1].id))?;
        let mut out = Vec::new();
        assert_eq!(index.read_to(&pair.1, 1, 2, &mut out)?, 2);
        assert_eq!(out, vec![0xa5; 2]);
        assert_eq!(index.read_to(&pair.1, MAX_CHUNK_BYTES as u64, 1, &mut out).unwrap_err().kind(), ErrorKind::NotFound);
        assert_eq!(out.len(), 2);
        Ok(())
    }

    #[test]
    fn empty_and_repeated_chunks_have_distinct_recipe_edges() -> io::Result<()> {
        let pair = Pair::new()?;
        let cap = ChunkLimits::default();
        let zero = ChunkLimits { max_bytes: 0, max_chunks: 0 };
        let (empty, recipe) = pair.1.put_chunked(&[][..], zero)?;
        assert!(recipe.chunks.is_empty());
        assert_eq!(pair.1.copy_chunked_from(&pair.1, empty, zero)?, ChunkTransfer::default());
        assert_eq!(pair.1.restore_chunked(empty, zero)?, ObjectId::try_of(&[])?);
        let bytes = vec![0xa5; 3 * MAX_CHUNK_BYTES + 6];
        let (id, recipe) = pair.1.put_chunked(Cursor::new(&bytes), cap)?;
        assert_eq!(recipe.chunks[0], recipe.chunks[1]);
        let children = pair.1.chunk_recipe_children(id, cap)?;
        assert_eq!(children.len(), 2);
        assert!(!children.contains(&recipe.content));
        let copied = pair.2.copy_chunked_from(&pair.1, id, cap)?;
        assert_eq!(copied.copied_chunks, 2);
        assert_eq!(pair.2.get(pair.2.restore_chunked(id, cap)?)?, bytes);
        Ok(())
    }

    #[test]
    fn concurrent_admission_of_shared_chunks_keeps_each_recipe_readable() -> io::Result<()> {
        use std::{sync::Barrier, thread};

        let pair = Pair::new()?;
        let cap = ChunkLimits::default();
        let start = Barrier::new(4);
        let store = &pair.1;
        thread::scope(|scope| -> io::Result<()> {
            let mut writers = Vec::new();
            for tail in 1..=4 {
                let start = &start;
                writers.push(scope.spawn(move || -> io::Result<_> {
                    let mut bytes = vec![0xa5; 3 * MAX_CHUNK_BYTES];
                    bytes.push(tail);
                    start.wait();
                    let (id, recipe) = store.put_chunked(&bytes[..], cap)?;
                    assert_eq!(recipe.chunks[0], recipe.chunks[1]);
                    assert_eq!(recipe.content, ObjectId::try_of(&bytes)?);
                    Ok((id, recipe.content))
                }));
            }
            for writer in writers {
                let (id, content) = writer.join().expect("chunk writer")?;
                let index = ChunkIndex::open(store, id, cap)?;
                assert_eq!(index.verify_content(store)?, content);
            }
            Ok(())
        })
    }

    #[test]
    fn failed_existing_chunk_verification_keeps_recipe_unpublished() -> io::Result<()> {
        let pair = Pair::new()?;
        let cap = ChunkLimits::default();
        let bytes = vec![0xa5; MAX_CHUNK_BYTES + 1];
        let (id, recipe) = pair.1.put_chunked(&bytes[..], cap)?;
        let chunk = recipe.chunks[0];
        fs::write(pair.2.path(chunk.id), vec![0x42; chunk.bytes as usize])?;
        assert_eq!(pair.2.put_chunked(&bytes[..], cap).unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(pair.2.get(id).unwrap_err().kind(), ErrorKind::NotFound);
        Ok(())
    }

    #[test]
    fn dishonest_boundary_and_content_never_publish_receiver_recipe() -> io::Result<()> {
        let pair = Pair::new()?;
        let cap = ChunkLimits::default();
        let data = vec![0x42; 2 * MAX_CHUNK_BYTES + 1];
        let (_, good) = pair.1.put_chunked(&data[..], cap)?;
        let cut = MIN_CHUNK_BYTES + 2;
        let mut malformed = good.clone();
        malformed.chunks = vec![
            ChunkRef { id: pair.1.put(&data[..cut])?, bytes: cut as u32 },
            ChunkRef { id: pair.1.put(&data[cut..cut + MAX_CHUNK_BYTES])?, bytes: MAX_CHUNK_BYTES as u32 },
            ChunkRef { id: pair.1.put(&data[cut + MAX_CHUNK_BYTES..])?, bytes: (data.len()-cut-MAX_CHUNK_BYTES) as u32 },
        ];
        let mut wrong_hash = good;
        wrong_hash.content = ObjectId::try_of(b"false content identity")?;
        for recipe in [malformed, wrong_hash] {
            let id = pair.1.put(&recipe.encode()?)?;
            assert_eq!(pair.2.copy_chunked_from(&pair.1, id, cap).unwrap_err().kind(), ErrorKind::InvalidData);
            assert!(!pair.2.path(id).exists());
            assert!(!pair.2.path(recipe.content).exists());
        }
        Ok(())
    }

    #[test]
    fn read_ahead_respects_reservations_releases_on_seek_and_recovers_failed_speculation() -> io::Result<()> {
        use std::{io::{Seek, SeekFrom}, sync::Arc};
        let pair = Pair::new()?;
        let mut random = 31u32;
        let bytes: Vec<_> = (0..2 << 20).map(|_| {
            random ^= random << 13; random ^= random >> 17; random ^= random << 5; random as u8
        }).collect();
        let (id, recipe) = pair.1.put_chunked(&bytes[..], Default::default())?;
        let index = Arc::new(ChunkIndex::open(&pair.1, id, Default::default())?);
        let limits = ReadAheadLimits { max_chunks:3, max_bytes:2*MAX_CHUNK_BYTES };
        let mut reader = ChunkReadAhead::new(pair.1.clone(), index, limits)?;
        assert!(!reader.stats().worker_started);
        let third = recipe.chunks[2];
        let saved = fs::read(pair.1.path(third.id))?;
        fs::remove_file(pair.1.path(third.id))?;
        for chunk in &recipe.chunks[..2] { reader.read_exact(&mut vec![0; chunk.bytes as usize])?; }
        let failed = reader.wait_for_prefetch();
        assert_eq!((failed.failed_ahead,failed.reserved_chunks),(1,0));
        assert_eq!(reader.read(&mut [0;1]).unwrap_err().kind(), ErrorKind::NotFound);
        fs::write(pair.1.path(third.id), vec![0; third.bytes as usize])?;
        assert_eq!(reader.read(&mut [0;1]).unwrap_err().kind(), ErrorKind::InvalidData);
        fs::write(pair.1.path(third.id), saved)?;
        let mut suffix = Vec::new(); reader.read_to_end(&mut suffix)?;
        let cut = (recipe.chunks[0].bytes + recipe.chunks[1].bytes) as usize;
        assert_eq!(suffix,bytes[cut..]);
        let seq = reader.wait_for_prefetch();
        assert!(seq.prefetched_hits > 0 && seq.peak_reserved_bytes <= limits.max_bytes);
        assert!(seq.peak_reserved_chunks <= limits.max_chunks);
        reader.seek(SeekFrom::Start(17))?;
        assert_eq!(reader.stats().reserved_chunks,0);
        let mut sample=[0;23]; reader.read_exact(&mut sample)?;
        assert_eq!(sample,bytes[17..40]);
        assert!(reader.seek(SeekFrom::Current(-41)).is_err());
        let end=reader.finish();
        assert!(end.worker_joined && !end.worker_unavailable);
        assert_eq!((end.reserved_chunks,end.reserved_bytes),(0,0));
        Ok(())
    }

    #[test]
    fn shared_read_ahead_budget_charges_idle_demand_and_falls_back_without_waiting() -> io::Result<()> {
        use std::{io::{Seek, SeekFrom}, sync::Arc};
        let pair = Pair::new()?;
        let bytes = vec![75u8; 4*MAX_CHUNK_BYTES+7];
        let (id, recipe) = pair.1.put_chunked(&bytes[..], Default::default())?;
        let index = Arc::new(ChunkIndex::open(&pair.1, id, Default::default())?);
        let limit = ReadAheadBudgetLimits { max_bytes:MAX_CHUNK_BYTES, max_chunks:1, max_workers:0 };
        let group = Arc::new(ReadAheadBudget::new(limit)?);
        let open = || ChunkReadAhead::with_budget(pair.1.clone(), index.clone(), Default::default(), group.clone());
        let (mut first,mut second)=(open()?,open()?);
        assert_eq!(group.stats(),ReadAheadBudgetStats::default());
        let mut buf=[0;131];
        first.read_exact(&mut buf)?;
        let first_size=recipe.chunks[0].bytes as usize;
        assert_eq!((group.stats().reserved_bytes,group.stats().reserved_chunks),(first_size,1));
        second.read_exact(&mut buf)?;
        assert_eq!(buf,[75;131]);
        assert_eq!((second.stats().unbuffered_reads,group.stats().reserved_chunks),(1,1));
        first.seek(SeekFrom::End(0))?;
        assert_eq!(group.stats().reserved_bytes,0);
        second.read_exact(&mut buf)?;
        assert_eq!(group.stats().reserved_bytes,first_size);
        drop(second);
        assert_eq!(group.stats().reserved_chunks,0);
        // A failed reservation-backed demand still releases its full charge.
        let last=recipe.chunks.last().unwrap();
        fs::remove_file(pair.1.path(last.id))?;
        fs::write(pair.1.path(last.id), vec![0;last.bytes as usize])?;
        first.seek(SeekFrom::End(-1))?;
        assert_eq!(first.read(&mut buf).unwrap_err().kind(),ErrorKind::InvalidData);
        assert_eq!((group.stats().reserved_bytes,group.stats().workers),(0,0));
        assert_eq!(group.stats().peak_chunks,1);
        Ok(())
    }

    #[test]
    fn explicit_requests_train_at_completed_demand_boundaries_and_ignore_internal_chunk_crossings() -> io::Result<()> {
        use std::{io::{Seek, SeekFrom}, sync::Arc};
        let pair = Pair::new()?;
        let mut state = 0x9425_5231u32;
        let bytes: Vec<_> = (0..2 << 20).map(|_| {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5; state as u8
        }).collect();
        let (id,recipe) = pair.1.put_chunked(&bytes[..], Default::default())?;
        let index = Arc::new(ChunkIndex::open(&pair.1, id, Default::default())?);
        let mut ends = vec![0usize];
        for c in &recipe.chunks { ends.push(ends.last().unwrap() + c.bytes as usize); }
        let open = || ChunkReadAhead::new(pair.1.clone(), index.clone(), Default::default());
        let (mut explicit, mut positional) = (open()?,open()?);
        for part in [6,3,0] {
            let (start,end) = (ends[part],ends[part+3]);
            explicit.begin_request(start as u64,(end-start) as u64)?;
            positional.seek(SeekFrom::Start(start as u64))?;
            for r in [&mut explicit,&mut positional] {
                let mut data=vec![0;end-start]; r.read_exact(&mut data)?;
                assert_eq!(data,bytes[start..end]);
                assert_eq!(r.stream_position()?,end as u64);
                assert!(!r.stats().worker_started);
            }
        }
        assert_eq!((explicit.stats().explicit_requests,explicit.stats().adjacent_requests),(3,0));
        let at=ends[3] as u64;
        explicit.begin_request(at,0)?;
        explicit.seek(SeekFrom::Start(at))?;
        explicit.begin_request(at,(ends[8]-ends[3]) as u64)?;
        explicit.read_exact(&mut [0;1])?;
        assert_eq!(explicit.stats().adjacent_requests,1);
        assert!(explicit.wait_for_prefetch().verified_ahead>0);
        // Announcing a new range after consuming only one byte does not finish
        // the previous declared request, even though the actual cursor matches.
        explicit.begin_request(at+1, 900)?;
        explicit.read_exact(&mut [0;901])?;
        assert_eq!((explicit.stats().explicit_requests,explicit.stats().adjacent_requests),(5,1));
        assert_eq!(explicit.stats().reserved_bytes,0);
        Ok(())
    }

}
