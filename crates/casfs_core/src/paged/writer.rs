use super::*;

/// Construct a directory in strict unsigned raw-basename order. Emits a leaf
/// per 128 entries and an index node per 64 children, with partial tails.
/// Only one leaf and one group of child edges per level are buffered.
/// On failure, immutable pages already put into the store may remain. Callers
/// building several directories and a generation root must hold their own
/// mutation lease across the entire sequence through durable root publication.
pub fn store_directory<I>(store: &Store, entries: I) -> io::Result<DirRef>
where
    I: IntoIterator<Item = io::Result<PagedEntry>>,
{
    let _pages = store.mutation_lease()?;
    let mut index = IndexBuilder::default();
    let mut put = |bytes: &[u8]| store.put_held(bytes);
    let mut leaf = Vec::with_capacity(LEAF_ROWS);
    let mut previous = Vec::new();
    let mut count = 0u64;
    for entry in entries {
        let entry = entry?;
        entry.validate()?;
        if entry.name <= previous {
            return Err(invalid("paged input names must be strictly increasing"));
        }
        if count == capacity(MAX_LEVEL) {
            return Err(invalid("paged directory exceeds maximum height"));
        }
        count += 1;
        previous.clone_from(&entry.name);
        leaf.push(entry);
        if leaf.len() == LEAF_ROWS {
            index.push(store_leaf(store, &leaf)?, &mut put)?;
            leaf.clear();
        }
    }
    if count == 0 {
        return Ok(DirRef {
            level: 0,
            top: store.put_held(&wire::encode_leaf(&[]))?,
            direct_entries: 0,
            direct_subdirs: 0,
        });
    }
    if !leaf.is_empty() {
        index.push(store_leaf(store, &leaf)?, &mut put)?;
    }
    index.finish(&mut put)
}

/// Store a fixed-size generation descriptor. Child metadata and payloads are
/// declarations until their individual objects have been authenticated.
pub fn store_root(store: &Store, root_mode: u16, root: &DirRef) -> io::Result<ObjectId> {
    if root_mode > 0o7777 {
        return Err(invalid("invalid paged root mode"));
    }
    root.validate(true)?;
    store.put(&wire::encode_root(root_mode, root))
}

fn store_leaf(store: &Store, entries: &[PagedEntry]) -> io::Result<Edge> {
    let first = entries.first().expect("nonempty leaf").name.clone();
    let last = entries.last().expect("nonempty leaf").name.clone();
    let direct_subdirs = entries
        .iter()
        .filter(|e| matches!(e.kind, PagedKind::Directory(_)))
        .count() as u64;
    let child = DirRef {
        level: 0,
        top: store.put_held(&wire::encode_leaf(entries))?,
        direct_entries: entries.len() as u64,
        direct_subdirs,
    };
    Ok(Edge { first, last, child })
}

fn store_index(edges: &[Edge], put: &mut impl FnMut(&[u8]) -> io::Result<ObjectId>) -> io::Result<Edge> {
    let first = edges.first().expect("nonempty index");
    let level = first.child.level + 1;
    // Each edge was constructed here from at most capacity(level - 1)
    // entries. At most FANOUT such edges can reach this function.
    let child = DirRef {
        level,
        top: put(&wire::encode_index(level, edges))?,
        direct_entries: edges.iter().map(|e| e.child.direct_entries).sum(),
        direct_subdirs: edges.iter().map(|e| e.child.direct_subdirs).sum(),
    };
    Ok(Edge {
        first: first.first.clone(),
        last: edges.last().unwrap().last.clone(),
        child,
    })
}

#[derive(Default)]
pub(super) struct IndexBuilder {
    // levels[i] contains child references at height i waiting for a parent.
    levels: Vec<Vec<Edge>>,
}

impl IndexBuilder {
    pub(super) fn push(&mut self, mut edge: Edge, put: &mut impl FnMut(&[u8]) -> io::Result<ObjectId>) -> io::Result<()> {
        loop {
            let at = usize::from(edge.child.level);
            if self.levels.len() == at {
                self.levels.push(Vec::with_capacity(FANOUT));
            }
            let group = &mut self.levels[at];
            group.push(edge);
            if group.len() < FANOUT {
                return Ok(());
            }
            edge = store_index(group, put)?;
            group.clear();
        }
    }

    pub(super) fn finish(mut self, put: &mut impl FnMut(&[u8]) -> io::Result<ObjectId>) -> io::Result<DirRef> {
        let mut at = 0;
        loop {
            if at + 1 == self.levels.len() && self.levels[at].len() == 1 {
                return Ok(self.levels[at].pop().unwrap().child);
            }
            if !self.levels[at].is_empty() {
                let parent = store_index(&self.levels[at], put)?;
                self.levels[at].clear();
                self.push(parent, put)?;
            }
            at += 1;
        }
    }
}
