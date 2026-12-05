//! Separate local-only metadata from bounded, pin-protected chunk payloads.
use super::{invalid, ChunkRef, MAX_CHUNK_BYTES};
use crate::{pack::LocalObject, pinned, Store};
use std::{fs::File, io};

pub(crate) enum Payload {
    Local(LocalObject),
    /// Read-only tier descriptor, verified and shared-locked against eviction.
    Resident(File),
}

impl Payload {
    pub(crate) fn bytes(self, chunk: ChunkRef) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(chunk.bytes as usize).map_err(io::Error::other)?;
        match self {
            Self::Local(object) => { object.read(chunk.id, &mut bytes)?; }
            Self::Resident(file) => {
                let metadata = file.metadata()?;
                if metadata.len() != u64::from(chunk.bytes) { return Err(invalid("pinned chunk length changed")); }
                pinned::read_verified(file, &metadata, chunk.id, &mut bytes)?;
            }
        }
        Ok(bytes)
    }

    pub(super) fn file(self, chunk: ChunkRef) -> io::Result<File> {
        match self {
            Self::Local(object) => object.verified_file(chunk.id),
            Self::Resident(file) => Ok(file),
        }
    }
}

impl Store {
    pub(crate) fn typed_access(&self) -> io::Result<()> {
        if self.origin_enabled() && !self.bounded_origin_enabled() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "typed operations require a local store or bounded directory origin"));
        }
        Ok(())
    }

    pub(crate) fn typed_payload(&self, chunk: ChunkRef) -> io::Result<Payload> {
        self.typed_access()?;
        if chunk.bytes == 0 || chunk.bytes as usize > MAX_CHUNK_BYTES { return Err(invalid("chunk length outside FastCDC bounds")); }
        let expected = u64::from(chunk.bytes);
        match self.local_object(chunk.id) {
            Ok(object) if object.len() == expected => Ok(Payload::Local(object)),
            Ok(_) => Err(invalid("local chunk length differs from recipe")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match &self.origin {
                Some(origin) => Ok(Payload::Resident(origin.open_cached_chunk(chunk.id, expected)?)),
                None => Err(e),
            },
            Err(e) => Err(e),
        }
    }
}
