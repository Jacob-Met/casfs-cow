//! Prefix-owned immutable blob storage. Backends must report read/validation
//! errors distinctly from missing keys and implement atomic create-if-absent.
use crate::{digest, pinned, ObjectId, Pending};
use std::{
    fs::{self, File},
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobKey {
    Generation(ObjectId),
    /// Full CASFSCG1 metadata, addressed by its envelope digest.
    ChunkedGeneration(ObjectId),
    /// FastCDC recipe bytes addressed by the digest of their encoding.
    ChunkRecipe(ObjectId),
    /// Ordinary V1 transfer recipe keyed by its whole payload digest.
    Recipe(ObjectId),
    Chunk(ObjectId),
}

impl BlobKey {
    pub fn name(self) -> String {
        match self {
            Self::Generation(id) => format!("generation-{id}"),
            Self::ChunkedGeneration(id) => format!("chunked-generation-{id}"),
            Self::ChunkRecipe(id) => format!("chunk-recipe-{id}"),
            Self::Recipe(id) => format!("recipe-{id}"),
            Self::Chunk(id) => format!("chunk-{id}"),
        }
    }
}

pub trait ObjectBackend {
    /// Verify a stored blob against its expected checksum and size (or use
    /// authenticated provider checksums). Return false only for a missing key.
    fn has_verified(&self, key: BlobKey, sha: ObjectId, bytes: u64) -> io::Result<bool>;
    /// Refuse an oversized body before allocation. Callers authenticate bytes.
    fn fetch(&self, key: BlobKey, maximum: usize) -> io::Result<Vec<u8>>;
    /// Install immutable bytes atomically. Verify a competing winner.
    fn install(&self, key: BlobKey, sha: ObjectId, bytes: &[u8]) -> io::Result<()>;
}

/// Persistent implementation for an explicitly supplied local or mounted
/// object-store prefix providing Linux atomic hard links and directory fsync.
pub struct DirectoryObjectStore(PathBuf);

impl DirectoryObjectStore {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().canonicalize()?;
        pinned::directory_reader(&path)?;
        Ok(Self(path))
    }
}

fn invalid() -> io::Error { io::Error::new(ErrorKind::InvalidData, "object-store blob integrity failure") }

impl ObjectBackend for DirectoryObjectStore {
    fn has_verified(&self, key: BlobKey, sha: ObjectId, bytes: u64) -> io::Result<bool> {
        let f = match pinned::regular_reader(&self.0.join(key.name())) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let m = f.metadata()?;
        if m.len() != bytes { return Err(invalid()); }
        pinned::read_verified(f, &m, sha, io::sink())?;
        Ok(true)
    }

    fn fetch(&self, key: BlobKey, maximum: usize) -> io::Result<Vec<u8>> {
        use std::io::Read;
        let f = pinned::regular_reader(&self.0.join(key.name()))?;
        let size = f.metadata()?.len();
        if size > maximum as u64 { return Err(invalid()); }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size as usize).map_err(io::Error::other)?;
        f.take(size + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size { return Err(invalid()); }
        Ok(bytes)
    }

    fn install(&self, key: BlobKey, sha: ObjectId, bytes: &[u8]) -> io::Result<()> {
        if digest::hash_bytes(bytes)? != sha { return Err(invalid()); }
        let (pending, mut file) = Pending::create(&self.0, "object")?;
        file.write_all(bytes)?;
        let mut perms = file.metadata()?.permissions();
        perms.set_readonly(true);
        file.set_permissions(perms)?;
        file.sync_all()?;
        match fs::hard_link(pending.path(), self.0.join(key.name())) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if !self.has_verified(key, sha, bytes.len() as u64)? { return Err(invalid()); }
            }
            Err(e) => return Err(e),
        }
        pending.unlink()?;
        File::open(&self.0)?.sync_all()
    }
}
