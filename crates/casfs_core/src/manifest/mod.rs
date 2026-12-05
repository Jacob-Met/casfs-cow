//! Canonical Linux directory snapshots. Names and symlink targets are raw bytes.
//! Preserves permissions and in-tree regular/symlink hardlinks. Owner, timestamps,
//! ACLs, sparse allocation and special filesystem nodes are outside v1.
//! Capture requires a quiescent tree. Restore requires a trusted parent directory.
use crate::{ObjectId, Store};
use std::{io, path::Path};

mod capture;
mod codec;
mod delta;
mod linux;
mod metadata;
pub use metadata::{LoadedMetadata, MetadataReadLimits};
pub(crate) mod restore;
pub(crate) use restore::restore_with;
mod xattrs;
mod native_xattrs;
pub use xattrs::{ManifestXattrs, UserXattrs};
pub(crate) use xattrs::valid_name as valid_user_xattr_name;
pub(crate) use delta::resolve_history;

const MAGIC: &[u8; 8] = b"CASFSM\0\x01";
const XATTR_MAGIC: &[u8; 8] = b"CASFSM\0\x02";
pub(crate) const MAX_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 131_072;
const MAX_PATH: usize = 4095;
const MAX_DEPTH: usize = 256;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EntryKind {
    Directory {
        mode: u16,
    },
    Regular {
        mode: u16,
        id: ObjectId,
    },
    Symlink {
        mode: u16,
        target: Vec<u8>,
    },
    /// Direct index of the regular file or symlink with the smallest raw path.
    Alias {
        primary: usize,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub path: Vec<u8>,
    pub kind: EntryKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    root_mode: u16,
    entries: Vec<Entry>,
    xattrs: ManifestXattrs,
}

impl Manifest {
    pub fn capture(store: &Store, root: impl AsRef<Path>) -> io::Result<Self> {
        capture::capture(store, root.as_ref())
    }

    pub fn store(&self, store: &Store) -> io::Result<ObjectId> {
        store.put(&self.encode()?)
    }

    pub fn load(store: &Store, id: ObjectId) -> io::Result<Self> {
        Ok(delta::load(store, id)?.manifest)
    }

    /// IDs of the validated generation chain, requested generation first and base last.
    /// This metadata-only operation never requests regular payloads from an origin.
    pub fn metadata_objects(store: &Store, id: ObjectId) -> io::Result<Vec<ObjectId>> {
        Ok(delta::load(store, id)?.generations)
    }

    /// Construct a manifest from strictly sorted raw paths and direct backward
    /// alias indexes. Apply the same structural and size limits as disk input.
    pub fn from_entries(root_mode: u16, entries: Vec<Entry>) -> io::Result<Self> {
        if entries.len() > MAX_ENTRIES {
            return Err(invalid("too many manifest entries"));
        }
        let tree = Self { root_mode, entries, xattrs: ManifestXattrs::new() };
        Self::decode(&tree.encode()?)
    }

    /// Store only changes relative to the given verified generation. An
    /// unchanged view reuses its parent ID without creating another object.
    pub fn store_delta(&self, store: &Store, parent: ObjectId) -> io::Result<ObjectId> {
        delta::store_delta(self, store, parent)
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn root_mode(&self) -> u16 {
        self.root_mode
    }

    pub fn restore_new(&self, store: &Store, destination: impl AsRef<Path>) -> io::Result<()> {
        restore::restore(self, store, destination.as_ref())
    }
}
