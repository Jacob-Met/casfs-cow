//! Duplex transfer over caller-owned streams. On error close the session and
//! retry. Callers own peer authentication, I/O timeouts and disconnection.
mod backend;
mod generation;
mod typed;
pub use typed::{
    pull_chunked_generation, pull_chunked_generations, push_chunked_generation, push_chunked_generations,
    BatchError, BatchTransfer,
};
mod https;
pub use https::{PresignedMethod, PresignedObjectStore};
pub use backend::{BlobKey, DirectoryObjectStore, ObjectBackend};
pub use generation::{pull_generation, push_generation, GenerationLimits, GenerationTransfer};

use crate::{
    pack::fastcdc::{ChunkLimits, ChunkRecipe, ChunkRef, ChunkTransfer, MAX_CHUNK_BYTES},
    ObjectId, Store,
};
use std::{collections::HashMap, io::{self, ErrorKind, Read, Write}};

const OFFER: &[u8; 8] = b"CASFSOF1";
const WANT: &[u8; 8] = b"CASFSRQ1";
const CHUNK: &[u8; 4] = b"CHK1";
const END: &[u8; 8] = b"CASFSEN1";
const ACK: &[u8; 8] = b"CASFSAK1";

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

fn read_array<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn expect<const N: usize>(input: &mut impl Read, expected: &[u8; N]) -> io::Result<()> {
    if &read_array::<N>(input)? != expected { return Err(invalid("unexpected chunk protocol frame")); }
    Ok(())
}

fn read_u32(input: &mut impl Read) -> io::Result<u32> {
    Ok(u32::from_be_bytes(read_array(input)?))
}

fn buffer(len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(io::Error::other)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

fn unique(recipe: &ChunkRecipe) -> io::Result<Vec<ChunkRef>> {
    let mut seen = HashMap::new();
    seen.try_reserve(recipe.chunks.len()).map_err(io::Error::other)?;
    let mut chunks = Vec::new();
    chunks.try_reserve_exact(recipe.chunks.len()).map_err(io::Error::other)?;
    for &chunk in &recipe.chunks {
        match seen.insert(chunk.id, chunk.bytes) {
            Some(n) if n != chunk.bytes => return Err(invalid("conflicting chunk lengths")),
            Some(_) => {}
            None => chunks.push(chunk),
        }
    }
    Ok(chunks)
}

fn wanted(mask: &[u8], ordinal: usize) -> bool {
    mask[ordinal / 8] & (1 << (ordinal % 8)) != 0
}

fn receipt(chunks: &[ChunkRef], mask: &[u8]) -> ChunkTransfer {
    let mut counts = ChunkTransfer::default();
    for (i, chunk) in chunks.iter().enumerate() {
        if wanted(mask, i) {
            counts.copied_chunks += 1;
            counts.copied_bytes += u64::from(chunk.bytes);
        } else {
            counts.reused_chunks += 1;
            counts.reused_bytes += u64::from(chunk.bytes);
        }
    }
    counts
}

fn ack_bytes(counts: ChunkTransfer) -> [u8; 24] {
    let mut bytes = [0; 24];
    bytes[..4].copy_from_slice(&counts.copied_chunks.to_be_bytes());
    bytes[4..12].copy_from_slice(&counts.copied_bytes.to_be_bytes());
    bytes[12..16].copy_from_slice(&counts.reused_chunks.to_be_bytes());
    bytes[16..24].copy_from_slice(&counts.reused_bytes.to_be_bytes());
    bytes
}

/// Offer a recipe; send only requested distinct chunks. Success requires a
/// matching acknowledgment of completed receiver verification and publication.
pub fn send_chunked<S: Read + Write>(
    store: &Store, stream: &mut S, expected_recipe: ObjectId, limits: ChunkLimits,
) -> io::Result<ChunkTransfer> {
    limits.validate()?;
    store.chunk_local()?;
    let _transfer = store.mutation_lease()?;
    let recipe = store.load_chunk_recipe(expected_recipe, limits)?;
    let encoded = recipe.encode()?;
    let chunks = unique(&recipe)?;
    stream.write_all(OFFER)?;
    stream.write_all(&expected_recipe.0)?;
    stream.write_all(&(encoded.len() as u32).to_be_bytes())?;
    stream.write_all(&encoded)?;
    stream.flush()?;

    expect(stream, WANT)?;
    expect(stream, &expected_recipe.0)?;
    if read_u32(stream)? as usize != chunks.len() {
        return Err(invalid("receiver requested a different chunk roster"));
    }
    let mut mask = buffer(chunks.len().div_ceil(8))?;
    stream.read_exact(&mut mask)?;
    let used_bits = chunks.len() % 8;
    if used_bits != 0 && mask.last().is_some_and(|last| *last >> used_bits != 0) {
        return Err(invalid("nonzero unused bits in chunk request"));
    }
    let counts = receipt(&chunks, &mask);
    for (i, chunk) in chunks.iter().enumerate() {
        if wanted(&mask, i) {
            let bytes = store.chunk_object(chunk.id, MAX_CHUNK_BYTES, Some(chunk.bytes))?;
            stream.write_all(CHUNK)?;
            stream.write_all(&(i as u32).to_be_bytes())?;
            stream.write_all(&chunk.bytes.to_be_bytes())?;
            stream.write_all(&bytes)?;
        }
    }
    stream.write_all(END)?;
    stream.flush()?;
    expect(stream, ACK)?;
    expect(stream, &expected_recipe.0)?;
    expect(stream, &ack_bytes(counts))?;
    Ok(counts)
}

/// Receive a recipe into this store. Interrupted transfers retain completed
/// chunks. An acknowledgment failure can occur after recipe publication; a
/// retry verifies existing objects before requesting bytes.
pub fn receive_chunked<S: Read + Write>(
    store: &Store, stream: &mut S, expected_recipe: ObjectId, limits: ChunkLimits,
) -> io::Result<ChunkTransfer> {
    limits.validate()?;
    store.chunk_local()?;
    let _transfer = store.mutation_lease()?;
    expect(stream, OFFER)?;
    expect(stream, &expected_recipe.0)?;
    let size = read_u32(stream)? as usize;
    if !ChunkRecipe::valid_encoded_len(size, limits) {
        return Err(invalid("offered recipe length outside budget"));
    }
    let mut encoded = buffer(size)?;
    stream.read_exact(&mut encoded)?;
    if ObjectId::try_of(&encoded)? != expected_recipe { return Err(invalid("unexpected recipe digest")); }
    let recipe = ChunkRecipe::decode(&encoded, limits)?;
    let chunks = unique(&recipe)?;
    let mut mask = buffer(chunks.len().div_ceil(8))?;
    for (i, chunk) in chunks.iter().enumerate() {
        match store.chunk_object(chunk.id, MAX_CHUNK_BYTES, Some(chunk.bytes)) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => mask[i / 8] |= 1 << (i % 8),
            Err(e) => return Err(e),
        }
    }
    stream.write_all(WANT)?;
    stream.write_all(&expected_recipe.0)?;
    stream.write_all(&(chunks.len() as u32).to_be_bytes())?;
    stream.write_all(&mask)?;
    stream.flush()?;
    for (i, chunk) in chunks.iter().enumerate() {
        if wanted(&mask, i) {
            expect(stream, CHUNK)?;
            if read_u32(stream)? as usize != i || read_u32(stream)? != chunk.bytes {
                return Err(invalid("unexpected chunk ordinal or length"));
            }
            let mut bytes = buffer(chunk.bytes as usize)?;
            stream.read_exact(&mut bytes)?;
            if ObjectId::try_of(&bytes)? != chunk.id { return Err(invalid("wire chunk digest mismatch")); }
            store.put_held(&bytes)?;
        }
    }
    expect(stream, END)?;
    store.verify_chunk_stream(&recipe, io::sink())?;
    if store.put_held(&encoded)? != expected_recipe {
        return Err(invalid("installed recipe ID mismatch"));
    }
    let counts = receipt(&chunks, &mask);
    stream.write_all(ACK)?;
    stream.write_all(&expected_recipe.0)?;
    stream.write_all(&ack_bytes(counts))?;
    stream.flush()?;
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Cursor, path::PathBuf, sync::atomic::Ordering};

    struct Fixture(PathBuf, Store, Store);
    impl Fixture {
        fn new() -> io::Result<Self> {
            let n = crate::TEMP.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("casfs-transfer-{}-{n}", std::process::id()));
            fs::create_dir(&p)?;
            fs::create_dir(p.join("send"))?;
            fs::create_dir(p.join("receive"))?;
            Ok(Self(p.clone(), Store::open(p.join("send"))?, Store::open(p.join("receive"))?))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    struct Conversation { input: Cursor<Vec<u8>>, output: Vec<u8> }
    impl Read for Conversation {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { self.input.read(bytes) }
    }
    impl Write for Conversation {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.output.write(bytes) }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    #[test]
    fn partial_frame_retry_reuses_only_completed_chunks() -> io::Result<()> {
        let f = Fixture::new()?;
        let limits = ChunkLimits::default();
        let mut input = vec![0xa5; MAX_CHUNK_BYTES];
        input.extend_from_slice(b"last");
        let (id, recipe) = f.1.put_chunked(input.as_slice(), limits)?;
        assert_eq!(recipe.chunks.len(), 2);
        let encoded = recipe.encode()?;
        let mut offer = OFFER.to_vec();
        offer.extend_from_slice(&id.0);
        offer.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        offer.extend_from_slice(&encoded);
        let frame = |i: usize| -> io::Result<Vec<u8>> {
            let chunk = recipe.chunks[i];
            let mut bytes = CHUNK.to_vec();
            bytes.extend_from_slice(&(i as u32).to_be_bytes());
            bytes.extend_from_slice(&chunk.bytes.to_be_bytes());
            bytes.extend_from_slice(&f.1.get(chunk.id)?);
            Ok(bytes)
        };
        let mut partial = offer.clone();
        partial.extend(frame(0)?);
        partial.extend(CHUNK);
        let mut cut = Conversation { input: Cursor::new(partial), output: Vec::new() };
        assert_eq!(receive_chunked(&f.2, &mut cut, id, limits).unwrap_err().kind(), ErrorKind::UnexpectedEof);
        assert!(f.2.path(recipe.chunks[0].id).is_file());
        assert!(!f.2.path(recipe.chunks[1].id).exists());
        assert!(!f.2.path(id).exists());
        let mut rest = offer;
        rest.extend(frame(1)?);
        rest.extend(END);
        let mut retry = Conversation { input: Cursor::new(rest), output: Vec::new() };
        let receipt = receive_chunked(&f.2, &mut retry, id, limits)?;
        assert_eq!((receipt.reused_chunks, receipt.copied_chunks, receipt.copied_bytes), (1,1,4));
        assert_eq!(retry.output[44], 2);
        assert_eq!(f.2.get(f.2.restore_chunked(id, limits)?)?, input);
        Ok(())
    }

    #[test]
    fn shared_mutation_lease_excludes_collector_but_read_paths_do_not_lock() -> io::Result<()> {
        use std::os::fd::AsRawFd;
        extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
        let f = Fixture::new()?;
        let id = f.1.put(b"immutable bytes")?;
        let shared = f.1.mutation_lease()?;
        let collector = fs::File::open(f.1.object_directory())?;
        assert_eq!(unsafe { flock(collector.as_raw_fd(), 2 | 4) }, -1);
        assert_eq!(io::Error::last_os_error().kind(), ErrorKind::WouldBlock);
        drop(shared);
        assert_eq!(unsafe { flock(collector.as_raw_fd(), 2 | 4) }, 0);
        assert_eq!(f.1.get(id)?, b"immutable bytes");
        drop(collector);
        assert_eq!(f.1.put(b"immutable bytes")?, id);
        Ok(())
    }
}
