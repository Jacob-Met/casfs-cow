//! Bounded discovery of small immutable prefixes among known manifest objects.
use crate::{ObjectId, Store};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read, Seek},
    os::unix::fs::FileExt,
};

const MAX_PREFIX: usize = 256;

impl Store {
    fn pin_sized_file(&self, id: ObjectId, expected: u64) -> io::Result<File> {
        let object = self.local_object(id)?;
        if object.len() != expected {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected object length"));
        }
        match object {
            crate::pack::LocalObject::Loose(f, _) => Ok(f),
            packed => packed.verified_file(id),
        }
    }

    /// Verify a known-size object without hashing an oversized corrupt replacement.
    /// The returned read-only FD addresses the same inode whose bytes were checked.
    pub fn open_verified_sized(&self, id: ObjectId, expected: u64) -> io::Result<File> {
        let mut file = self.pin_sized_file(id, expected)?;
        let (digest, count) = crate::digest::transfer((&mut file).take(expected), io::sink())?;
        if digest != id || count != expected || file.metadata()?.len() != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "object content or length mismatch",
            ));
        }
        file.rewind()?;
        Ok(file)
    }

    /// Return a read-only pinned donor whose bytes equal `prefix` followed by
    /// exactly one arbitrary byte. Its *physical* EOF includes that extra byte;
    /// the caller must retain and enforce its own logical EOF on every read.
    ///
    /// Probes membership only in the supplied set. No store directory listing,
    /// unrelated object reads, retained payload cache or large-file hashing.
    /// Each probe hashes at most 257 bytes, with at most 256 probes per call.
    pub fn find_prefix_donor(
        &self,
        prefix: &[u8],
        candidates: &HashSet<ObjectId>,
    ) -> io::Result<Option<(ObjectId, File)>> {
        if candidates.is_empty() || prefix.is_empty() || prefix.len() > MAX_PREFIX {
            return Ok(None);
        }
        let mut buffer = [0u8; MAX_PREFIX + 1];
        let expected = &mut buffer[..prefix.len() + 1];
        expected[..prefix.len()].copy_from_slice(prefix);
        for suffix in u8::MIN..=u8::MAX {
            expected[prefix.len()] = suffix;
            let id = ObjectId::of(expected);
            if !candidates.contains(&id) {
                continue;
            }
            let file = match self.pin_sized_file(id, expected.len() as u64) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let mut actual = [0u8; MAX_PREFIX + 1];
            file.read_exact_at(&mut actual[..expected.len()], 0)?;
            if actual[..expected.len()] != *expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "prefix donor content mismatch",
                ));
            }
            // Equality proves SHA-256 of the complete pinned content is id.
            // Immutable store inodes use the same trust model as open_verified.
            return Ok(Some((id, file)));
        }
        Ok(None)
    }
}
