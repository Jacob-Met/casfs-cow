//! Local content-addressed directory metadata. A generation authenticates one
//! directory reference. Looking up a name authenticates pages on demand.
//! Payload IDs and declared lengths do not establish payload availability.
//! A binding identifies a file independently of other equal-content bindings.
//! This format has no hard-link group representation.
use crate::{ObjectId, Store};
use std::{io, num::NonZeroUsize};

pub mod typed;
mod payload;
mod retain;
pub use retain::retained_objects;
mod wire;
mod writer;
pub use writer::{store_directory, store_root};

const LEAF_ROWS: usize = 128;
const FANOUT: usize = 64;
const MAX_LEVEL: u8 = 4;
const MAX_PAGE_BYTES: u64 = 65536;
const ROOT_BYTES: u64 = 59;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn capacity(level: u8) -> u64 {
    LEAF_ROWS as u64 * (FANOUT as u64).pow(u32::from(level))
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != b"."
        && name != b".."
        && !name.contains(&b'/')
        && !name.contains(&0)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirRef {
    level: u8,
    top: ObjectId,
    direct_entries: u64,
    direct_subdirs: u64,
}

impl DirRef {
    pub fn level(&self) -> u8 {
        self.level
    }
    pub fn top(&self) -> ObjectId {
        self.top
    }
    pub fn direct_entries(&self) -> u64 {
        self.direct_entries
    }
    pub fn direct_subdirs(&self) -> u64 {
        self.direct_subdirs
    }

    // Only a whole directory must have minimal height. A rightmost partial
    // subtree may contain a single child at one or more intermediate levels.
    fn validate(&self, whole_directory: bool) -> io::Result<()> {
        if self.level > MAX_LEVEL
            || self.direct_entries > capacity(self.level)
            || self.direct_subdirs > self.direct_entries
            || (self.level > 0 && self.direct_entries == 0)
            || (whole_directory
                && self.level > 0
                && self.direct_entries <= capacity(self.level - 1))
        {
            return Err(invalid("invalid paged directory counts or height"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PagedEntry {
    pub name: Vec<u8>,
    pub mode: u16,
    pub kind: PagedKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PagedKind {
    File { object: ObjectId, len: u64 },
    Directory(DirRef),
    Symlink { object: ObjectId, len: u16 },
}

impl PagedEntry {
    fn validate(&self) -> io::Result<()> {
        if !valid_name(&self.name) || self.mode > 0o7777 {
            return Err(invalid("invalid paged entry name or mode"));
        }
        match &self.kind {
            PagedKind::Directory(dir) => dir.validate(true),
            PagedKind::File { len, .. } if *len > u64::MAX / 8 => {
                Err(invalid("paged file length exceeds SHA-256 capacity"))
            }
            PagedKind::Symlink { len, .. } if !(1..=4095).contains(len) || self.mode != 0o777 => {
                Err(invalid("invalid paged symlink mode or length"))
            }
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageReadLimits {
    pub max_objects: u64,
    pub max_bytes: u64,
}

impl Default for PageReadLimits {
    fn default() -> Self {
        let max_objects = u64::from(MAX_LEVEL) + 1;
        Self {
            max_objects,
            max_bytes: max_objects * MAX_PAGE_BYTES,
        }
    }
}

/// Actual fully authenticated local objects and encoded bytes in one operation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PageReceipt {
    pub objects: u64,
    pub encoded_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageRead<T> {
    pub value: T,
    pub receipt: PageReceipt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageBatch {
    pub entries: Vec<PagedEntry>,
    pub last_name: Option<Vec<u8>>,
    pub eof: bool,
}

pub struct PagedTree<'s> {
    store: &'s Store,
    root_mode: u16,
    root: DirRef,
    limits: PageReadLimits,
    open_receipt: PageReceipt,
}

struct Budget {
    limits: PageReadLimits,
    receipt: PageReceipt,
}

impl Budget {
    fn new(limits: PageReadLimits) -> Self {
        Self {
            limits,
            receipt: PageReceipt::default(),
        }
    }

    fn read(&mut self, store: &Store, id: ObjectId, cap: u64, exact: bool) -> io::Result<Vec<u8>> {
        if self.receipt.objects >= self.limits.max_objects {
            return Err(invalid("paged metadata object budget exhausted"));
        }
        let object = store.local_object(id)?;
        let len = object.len();
        if len > cap || (exact && len != cap) {
            return Err(invalid("paged metadata object has invalid encoded size"));
        }
        if len > self.limits.max_bytes - self.receipt.encoded_bytes {
            return Err(invalid("paged metadata byte budget exhausted"));
        }
        let mut buf = Vec::with_capacity(len as usize);
        object.read(id, &mut buf)?;
        self.receipt.objects += 1;
        self.receipt.encoded_bytes += len;
        Ok(buf)
    }
}

#[derive(Clone, Debug)]
struct Edge {
    first: Vec<u8>,
    last: Vec<u8>,
    child: DirRef,
}

enum Page<T = PagedEntry> {
    Leaf(Vec<T>),
    Index(Vec<Edge>),
}

impl Page {
    fn bounds(&self) -> Option<(&Vec<u8>, &Vec<u8>)> {
        match self {
            Page::Leaf(entries) => entries.first().zip(entries.last()).map(|(a,b)| (&a.name,&b.name)),
            Page::Index(edges) => edges.first().zip(edges.last()).map(|(a,b)| (&a.first,&b.last)),
        }
    }
}

enum Query<'a> {
    Exact(&'a [u8]),
    After(Option<&'a [u8]>),
    Ordinal(u64),
}

struct Route<T = PagedEntry> {
    first_ordinal: u64,
    entries: Vec<T>,
    rightmost: bool,
    receipt: PageReceipt,
}

fn route_with<T>(store: &Store, dir: &DirRef, query: Query<'_>, limits: PageReadLimits,
    decode: impl Fn(&[u8], &DirRef, Option<&(Vec<u8>, Vec<u8>)>) -> io::Result<Page<T>>,
) -> io::Result<Route<T>> {
    let mut current = dir.clone();
    let mut bounds = None;
    let mut rightmost = true;
    let mut first_ordinal = 0u64;
    let mut budget = Budget::new(limits);
    let entries = loop {
        let bytes = budget.read(store, current.top, MAX_PAGE_BYTES, false)?;
        match decode(&bytes, &current, bounds.as_ref())? {
            Page::Leaf(entries) => break entries,
            Page::Index(mut edges) => {
                let child_capacity = capacity(current.level - 1);
                let index = match query {
                    Query::Exact(name) => {
                        let at = edges.partition_point(|e| e.last.as_slice() < name);
                        if edges.get(at).is_none_or(|e| name < e.first.as_slice()) {
                            break Vec::new();
                        }
                        at
                    }
                    Query::After(None) => 0,
                    Query::After(Some(name)) => {
                        edges.partition_point(|e| e.last.as_slice() <= name)
                    }
                    Query::Ordinal(start) => {
                        let local = start
                            .checked_sub(first_ordinal)
                            .ok_or_else(|| invalid("paged rank before subtree"))?;
                        if local >= current.direct_entries {
                            break Vec::new();
                        }
                        usize::try_from(local / child_capacity)
                            .map_err(|_| invalid("paged child index overflow"))?
                    }
                };
                if index == edges.len() {
                    break Vec::new();
                }
                rightmost &= index + 1 == edges.len();
                // decode_index verified that every preceding child is full.
                let skipped = (index as u64)
                    .checked_mul(child_capacity)
                    .ok_or_else(|| invalid("paged ordinal overflow"))?;
                first_ordinal = first_ordinal
                    .checked_add(skipped)
                    .ok_or_else(|| invalid("paged ordinal overflow"))?;
                let edge = edges.swap_remove(index);
                bounds = Some((edge.first, edge.last));
                current = edge.child;
            }
        }
    };
    Ok(Route {
        first_ordinal,
        entries,
        rightmost,
        receipt: budget.receipt,
    })
}

impl<'s> PagedTree<'s> {
    /// Read and authenticate exactly the 59-byte generation descriptor.
    pub fn open_local(store: &'s Store, id: ObjectId, limits: PageReadLimits) -> io::Result<Self> {
        let mut budget = Budget::new(limits);
        let bytes = budget.read(store, id, ROOT_BYTES, true)?;
        let (root_mode, root) = wire::decode_root(&bytes)?;
        Ok(Self {
            store,
            root_mode,
            root,
            limits,
            open_receipt: budget.receipt,
        })
    }

    pub fn root(&self) -> &DirRef {
        &self.root
    }
    pub fn root_mode(&self) -> u16 {
        self.root_mode
    }
    pub fn open_receipt(&self) -> PageReceipt {
        self.open_receipt
    }

    fn route(&self, dir: &DirRef, query: Query<'_>) -> io::Result<Route> {
        route_with(self.store, dir, query, self.limits, wire::decode_page)
    }

    /// A validated routing gap gives an absent name. Unavailable or invalid
    /// pages along a required route propagate as errors.
    pub fn lookup(&self, dir: &DirRef, name: &[u8]) -> io::Result<PageRead<Option<PagedEntry>>> {
        let result = self.lookup_ranked(dir, name)?;
        Ok(PageRead {
            value: result.value.map(|(_, entry)| entry),
            receipt: result.receipt,
        })
    }

    /// Look up a raw binding and give its zero-based position within this
    /// directory. Equal-content bindings have independent ordinal positions.
    pub fn lookup_ranked(
        &self,
        dir: &DirRef,
        name: &[u8],
    ) -> io::Result<PageRead<Option<(u64, PagedEntry)>>> {
        check_query_name(name)?;
        let mut route = self.route(dir, Query::Exact(name))?;
        let at = route
            .entries
            .binary_search_by(|e| e.name.as_slice().cmp(name));
        let value = match at {
            Ok(i) => {
                let ordinal = route
                    .first_ordinal
                    .checked_add(i as u64)
                    .ok_or_else(|| invalid("paged ordinal overflow"))?;
                Some((ordinal, route.entries.swap_remove(i)))
            }
            Err(_) => None,
        };
        Ok(PageRead {
            value,
            receipt: route.receipt,
        })
    }

    /// Return at most one leaf slice after an exclusive raw basename. A cursor
    /// does not need to be present in this immutable directory.
    pub fn read_dir_after(
        &self,
        dir: &DirRef,
        after: Option<&[u8]>,
        limit: NonZeroUsize,
    ) -> io::Result<PageRead<PageBatch>> {
        if let Some(name) = after {
            check_query_name(name)?;
        }
        let route = self.route(dir, Query::After(after))?;
        let start = after.map_or(0, |key| {
            route.entries.partition_point(|e| e.name.as_slice() <= key)
        });
        Ok(route.batch(start, limit))
    }

    /// Read one leaf slice beginning at a zero-based ordinal. A position
    /// beyond the last binding still authenticates the directory's top page.
    pub fn read_dir_at(
        &self,
        dir: &DirRef,
        start: u64,
        limit: NonZeroUsize,
    ) -> io::Result<PageRead<PageBatch>> {
        let route = self.route(dir, Query::Ordinal(start))?;
        let local = start
            .checked_sub(route.first_ordinal)
            .ok_or_else(|| invalid("paged rank before leaf"))?;
        let offset = local.min(route.entries.len() as u64) as usize;
        Ok(route.batch(offset, limit))
    }
}

impl Route {
    fn batch(self, start: usize, limit: NonZeroUsize) -> PageRead<PageBatch> {
        let remaining = self.entries.len() - start;
        let eof = self.rightmost && remaining <= limit.get();
        let entries: Vec<_> = self
            .entries
            .into_iter()
            .skip(start)
            .take(limit.get())
            .collect();
        let last_name = entries.last().map(|e| e.name.clone());
        PageRead {
            value: PageBatch {
                entries,
                last_name,
                eof,
            },
            receipt: self.receipt,
        }
    }
}

fn check_query_name(name: &[u8]) -> io::Result<()> {
    if !valid_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid raw paged basename",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
