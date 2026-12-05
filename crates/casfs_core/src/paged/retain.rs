//! Bounded GC mark traversal of local V2 metadata. Regular file data is
//! never opened here; its identity and declared length are reference edges.
use super::*;
use std::collections::HashMap;

type Bounds = (Vec<u8>, Vec<u8>);

struct SeenPage {
    directory: DirRef,
    actual: Option<Bounds>,
    active: bool,
}

#[derive(Default)]
struct Mark {
    len: Option<u64>,
    metadata: bool,
    regular: bool,
    symlink_checked: bool,
    page: Option<SeenPage>,
}

impl Mark {
    fn length(&mut self, len: u64) -> io::Result<()> {
        if self.len.is_some_and(|old| old != len) {
            return Err(invalid("conflicting lengths for a retained object"));
        }
        self.len = Some(len);
        Ok(())
    }
}

enum Work {
    Page(DirRef, Option<Bounds>),
    Finish(ObjectId),
}

struct Marker<'a> {
    store: &'a Store,
    limit: usize,
    marks: HashMap<ObjectId, Mark>,
    budget: Budget,
    work: Vec<Work>,
}

impl Marker<'_> {
    fn mark(&mut self, id: ObjectId) -> io::Result<&mut Mark> {
        if !self.marks.contains_key(&id) {
            if self.marks.len() == self.limit {
                return Err(invalid("paged retention object budget exhausted"));
            }
            self.marks.try_reserve(1).map_err(io::Error::other)?;
            self.marks.insert(id, Mark::default());
        }
        Ok(self.marks.get_mut(&id).expect("marked object"))
    }

    fn read_metadata(&mut self, id: ObjectId, cap: u64, exact: bool) -> io::Result<Vec<u8>> {
        self.mark(id)?; // Reserve object budget before opening it.
        let bytes = self.budget.read(self.store, id, cap, exact)?;
        let mark = self.mark(id)?;
        mark.length(bytes.len() as u64)?;
        mark.metadata = true;
        Ok(bytes)
    }

    fn symlink(&mut self, object: ObjectId, len: u16) -> io::Result<()> {
        let mark = self.mark(object)?;
        mark.length(u64::from(len))?;
        if mark.symlink_checked { return Ok(()); }
        let bytes = self.read_metadata(object, u64::from(len), true)?;
        if bytes.contains(&0) { return Err(invalid("paged symlink target contains NUL")); }
        self.mark(object)?.symlink_checked = true;
        Ok(())
    }

    fn page(&mut self, directory: DirRef, bounds: Option<Bounds>) -> io::Result<()> {
        let id = directory.top;
        if let Some(previous) = self.mark(id)?.page.as_ref() {
            if previous.active { return Err(invalid("cycle in paged metadata")); }
            // Check every incoming edge even when the bytes were already read.
            if previous.directory != directory
                || (bounds.is_some() && previous.actual.as_ref() != bounds.as_ref())
            {
                return Err(invalid("inconsistent incoming edge for shared paged metadata"));
            }
            return Ok(());
        }
        let bytes = self.read_metadata(id, MAX_PAGE_BYTES, false)?;
        let page = wire::decode_page(&bytes, &directory, bounds.as_ref())?;
        let actual = page.bounds().map(|(first, last)| (first.clone(), last.clone()));
        self.mark(id)?.page = Some(SeenPage { directory, actual, active: true });
        // Retain child references, never decoded whole directories. Iteration
        // avoids recursion on directory depth and page-sharing multiplicity.
        let children = match &page {
            Page::Leaf(entries) => entries.len(),
            Page::Index(edges) => edges.len(),
        };
        self.work.try_reserve(children + 1).map_err(io::Error::other)?;
        self.work.push(Work::Finish(id));
        match page {
            Page::Index(edges) => {
                for edge in edges {
                    self.work.push(Work::Page(edge.child, Some((edge.first, edge.last))));
                }
            }
            Page::Leaf(entries) => {
                for entry in entries {
                    match entry.kind {
                        PagedKind::Directory(dir) => self.work.push(Work::Page(dir, None)),
                        PagedKind::File { object, len } => {
                            let mark = self.mark(object)?;
                            mark.length(len)?;
                            mark.regular = true;
                        }
                        PagedKind::Symlink { object, len } => self.symlink(object, len)?,
                    }
                }
            }
        }
        Ok(())
    }
}

/// Return sorted distinct metadata IDs and sorted distinct regular payload IDs.
/// The object budget covers their union. The byte budget covers authenticated
/// descriptor, page and raw symlink-target bytes. V2 has no alias or group
/// encoding; unknown tags are rejected by the ordinary page decoder.
/// Missing regular payloads remain in the result as references requiring retention.
pub fn retained_objects(
    store: &Store, root: ObjectId, max_objects: usize, max_metadata_bytes: u64,
) -> io::Result<(Vec<ObjectId>, Vec<ObjectId>)> {
    let mut marker = Marker {
        store, limit: max_objects, marks: HashMap::new(), work: Vec::new(),
        budget: Budget::new(PageReadLimits { max_objects: u64::MAX, max_bytes: max_metadata_bytes }),
    };
    let descriptor = marker.read_metadata(root, ROOT_BYTES, true)?;
    let (_, top) = wire::decode_root(&descriptor)?;
    marker.work.push(Work::Page(top, None));
    while let Some(work) = marker.work.pop() {
        match work {
            Work::Page(dir, bounds) => marker.page(dir, bounds)?,
            Work::Finish(id) => {
                let page = marker.marks.get_mut(&id).and_then(|mark| mark.page.as_mut())
                    .expect("finish follows an authenticated page");
                page.active = false;
            }
        }
    }
    let mut metadata = Vec::new();
    let mut regular = Vec::new();
    for (id, mark) in marker.marks {
        if mark.metadata {
            metadata.try_reserve(1).map_err(io::Error::other)?;
            metadata.push(id);
        }
        if mark.regular {
            regular.try_reserve(1).map_err(io::Error::other)?;
            regular.push(id);
        }
    }
    metadata.sort_unstable();
    regular.sort_unstable();
    Ok((metadata, regular))
}
