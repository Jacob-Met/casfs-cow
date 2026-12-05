//! Local authenticated directory pages with explicit FastCDC recipe bindings.
//! Opening a generation reads exactly its 92-byte root. Entry lookup reads
//! index/leaf pages only; inode groups, attributes, recipes and chunks are
//! separately verified at use. The CASFSPG2 and CASFSCG1 formats are distinct.
use super::{
    invalid, route_with, Budget, DirRef, Page, PageRead, PageReadLimits, PageReceipt, Query,
};
use crate::{
    manifest::UserXattrs,
    pack::fastcdc::{ChunkIndex, ChunkLimits},
    ObjectId, Store,
};
use std::{io, num::NonZeroUsize};
mod build;
mod codec;
mod retain;
mod restore;
pub use restore::{restore_new, RestoreLimits, RestoreUsage};
pub use build::{from_chunked, BuildUsage, Builder};
pub use retain::{retained_roots, verify_data, Retention, Verification};

const ROOT_BYTES: u64 = 92;
const GROUP_CAP: u64 = 4200;
const ATTR_CAP: u64 = 64 << 20;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Submitted rows during construction; expanded bindings across roots during marking.
    pub max_entries: u64,
    /// CAS writes during construction; distinct physical IDs during marking.
    pub max_objects: usize,
    /// Encoded bytes across each construction or graph-verification pass.
    pub max_metadata_bytes: u64,
    /// Bound traversal of shared pages across roots and canonical primary paths.
    pub max_steps: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 4_000_000,
            max_objects: 4_000_000,
            max_metadata_bytes: 1 << 30,
            max_steps: 8_000_000,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Directory(DirRef);
impl Directory {
    pub fn entries(&self) -> u64 {
        self.0.direct_entries()
    }
    pub fn subdirectories(&self) -> u64 {
        self.0.direct_subdirs()
    }
    pub fn top(&self) -> ObjectId {
        self.0.top()
    }
    pub fn level(&self) -> u8 {
        self.0.level()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Regular {
    pub mode: u16,
    pub attrs: Option<ObjectId>,
    pub recipe: ObjectId,
    pub logical_bytes: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group {
    /// Number of bindings in the expanded generation, including the primary.
    pub links: u64,
    pub primary: Vec<u8>,
    pub file: Regular,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Kind {
    Regular(Regular),
    Linked {
        group: ObjectId,
    },
    Directory {
        mode: u16,
        attrs: Option<ObjectId>,
        children: Directory,
    },
    Symlink {
        target: ObjectId,
        len: u16,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub name: Vec<u8>,
    pub kind: Kind,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Root {
    pub mode: u16,
    pub attrs: Option<ObjectId>,
    pub directory: Directory,
}
pub struct Batch {
    pub entries: Vec<Entry>,
    pub eof: bool,
}

pub struct TypedPagedTree<'s> {
    store: &'s Store,
    root: Root,
    limits: PageReadLimits,
    open_receipt: PageReceipt,
}
impl<'s> TypedPagedTree<'s> {
    pub fn open_local(
        store: &'s Store,
        root: ObjectId,
        limits: PageReadLimits,
    ) -> io::Result<Self> {
        let mut budget = Budget::new(limits);
        let bytes = budget.read(store, root, ROOT_BYTES, true)?;
        Ok(Self {
            store,
            root: codec::root(&bytes)?,
            limits,
            open_receipt: budget.receipt,
        })
    }
    /// The same store that authenticates this tree's routing and descriptors.
    pub fn store(&self) -> &'s Store {
        self.store
    }
    pub fn root(&self) -> &Root {
        &self.root
    }
    pub fn open_receipt(&self) -> PageReceipt {
        self.open_receipt
    }
    pub fn lookup(&self, dir: &Directory, name: &[u8]) -> io::Result<PageRead<Option<Entry>>> {
        lookup(self.store, dir, name, self.limits)
    }
    /// Return the authenticated zero-based ordinal used by directory cookies.
    pub fn lookup_ranked(
        &self,
        dir: &Directory,
        name: &[u8],
    ) -> io::Result<PageRead<Option<(u64, Entry)>>> {
        lookup_ranked(self.store, dir, name, self.limits)
    }
    /// Read at most one leaf from a zero-based ordinal.
    pub fn read_dir_at(
        &self,
        dir: &Directory,
        start: u64,
        limit: NonZeroUsize,
    ) -> io::Result<PageRead<Batch>> {
        let route = route_with(
            self.store,
            &dir.0,
            Query::Ordinal(start),
            self.limits,
            codec::page,
        )?;
        let offset = start
            .checked_sub(route.first_ordinal)
            .ok_or_else(|| invalid("invalid typed leaf rank"))?
            .min(route.entries.len() as u64) as usize;
        let eof = route.rightmost && route.entries.len() - offset <= limit.get();
        Ok(PageRead {
            value: Batch {
                entries: route
                    .entries
                    .into_iter()
                    .skip(offset)
                    .take(limit.get())
                    .collect(),
                eof,
            },
            receipt: route.receipt,
        })
    }
    pub fn group(&self, id: ObjectId) -> io::Result<PageRead<Group>> {
        let mut b = Budget::new(self.limits);
        let group = codec::group(&b.read(self.store, id, GROUP_CAP, false)?)?;
        Ok(PageRead {
            value: group,
            receipt: b.receipt,
        })
    }
    pub fn attributes(
        &self,
        id: ObjectId,
        limits: PageReadLimits,
    ) -> io::Result<PageRead<UserXattrs>> {
        let mut b = Budget::new(limits);
        let attrs = codec::attrs(&b.read(self.store, id, ATTR_CAP, false)?)?;
        Ok(PageRead {
            value: attrs,
            receipt: b.receipt,
        })
    }
    pub fn read_symlink(&self, entry: &Entry) -> io::Result<PageRead<Vec<u8>>> {
        let Kind::Symlink { target, len } = entry.kind else {
            return Err(invalid("typed entry is not a symlink"));
        };
        let mut b = Budget::new(self.limits);
        let bytes = b.read(self.store, target, u64::from(len), true)?;
        codec::target(&bytes)?;
        Ok(PageRead {
            value: bytes,
            receipt: b.receipt,
        })
    }
    pub fn open_recipe(&self, entry: &Entry, limits: ChunkLimits) -> io::Result<ChunkIndex> {
        let file = match &entry.kind {
            Kind::Regular(f) => f.clone(),
            Kind::Linked { group } => self.group(*group)?.value.file,
            _ => return Err(invalid("typed entry is not a regular file")),
        };
        let index = ChunkIndex::open(self.store, file.recipe, limits)?;
        if index.recipe().logical_bytes != file.logical_bytes {
            return Err(invalid("typed recipe length mismatch"));
        }
        Ok(index)
    }
}

fn lookup(
    store: &Store,
    dir: &Directory,
    name: &[u8],
    limits: PageReadLimits,
) -> io::Result<PageRead<Option<Entry>>> {
    let r = lookup_ranked(store, dir, name, limits)?;
    Ok(PageRead {
        value: r.value.map(|(_, e)| e),
        receipt: r.receipt,
    })
}
fn lookup_ranked(
    store: &Store,
    dir: &Directory,
    name: &[u8],
    limits: PageReadLimits,
) -> io::Result<PageRead<Option<(u64, Entry)>>> {
    super::check_query_name(name)?;
    let mut route = route_with(store, &dir.0, Query::Exact(name), limits, codec::page)?;
    let value = route
        .entries
        .binary_search_by(|e| e.name.as_slice().cmp(name))
        .ok()
        .map(|at| {
            (
                route.first_ordinal + at as u64,
                route.entries.swap_remove(at),
            )
        });
    Ok(PageRead {
        value,
        receipt: route.receipt,
    })
}

#[cfg(test)]
mod tests;
