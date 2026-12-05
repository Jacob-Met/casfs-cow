use super::*;
use crate::paged::{Edge, MAX_PAGE_BYTES};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug)]
pub struct Retention {
    pub objects: BTreeSet<ObjectId>,
    /// Actual authenticated encoded bytes, including canonical-primary lookups.
    pub metadata_bytes: u64,
    /// Entries in distinct typed leaf objects.
    pub entries: u64,
    /// Expanded directory bindings, including repeated paths through shared pages.
    pub logical_entries: u64,
    pub steps: u64,
}
type Bounds = (Vec<u8>, Vec<u8>);
type Child = (DirRef, Option<Bounds>);
#[derive(Clone, Copy, Default)]
struct Shape {
    entries: u64,
    depth: usize,
    path_bytes: usize,
}

struct PageInfo {
    dir: DirRef,
    bounds: Option<Bounds>,
    children: Vec<(Child, usize)>,
    local: Shape,
    expanded: Option<Shape>,
    groups: Vec<ObjectId>,
}
enum Work {
    Enter(Child),
    Leave(ObjectId),
}

struct Mark<'s> {
    store: &'s Store,
    limits: Limits,
    chunks: ChunkLimits,
    result: Retention,
    verify_payloads: bool,
    sizes: BTreeMap<ObjectId, u64>,
    pages: HashMap<ObjectId, PageInfo>,
    groups: HashMap<ObjectId, Group>,
    recipes: HashMap<ObjectId, u64>,
    attrs: HashSet<ObjectId>,
    targets: HashMap<ObjectId, u16>,
}
impl<'s> Mark<'s> {
    fn new(
        store: &'s Store,
        limits: Limits,
        chunks: ChunkLimits,
        verify_payloads: bool,
    ) -> io::Result<Self> {
        store.typed_access()?;
        chunks.validate()?;
        Ok(Self {
            store,
            verify_payloads,
            limits,
            chunks,
            result: Retention {
                objects: BTreeSet::new(),
                metadata_bytes: 0,
                entries: 0,
                logical_entries: 0,
                steps: 0,
            },
            sizes: Default::default(),
            pages: Default::default(),
            groups: Default::default(),
            recipes: Default::default(),
            attrs: Default::default(),
            targets: Default::default(),
        })
    }
    fn step(&mut self, n: u64) -> io::Result<()> {
        if n > self.limits.max_steps - self.result.steps {
            return Err(invalid("typed graph work limit exceeded"));
        }
        self.result.steps += n;
        Ok(())
    }
    fn object(&mut self, id: ObjectId) -> io::Result<()> {
        if !self.result.objects.contains(&id) {
            if self.result.objects.len() >= self.limits.max_objects {
                return Err(invalid("typed graph object limit exceeded"));
            }
            self.result.objects.insert(id);
        }
        Ok(())
    }
    fn length(&mut self, id: ObjectId, n: u64) -> io::Result<()> {
        if self.sizes.insert(id, n).is_some_and(|v| v != n) {
            return Err(invalid("typed graph has conflicting object lengths"));
        }
        Ok(())
    }
    fn read(&mut self, id: ObjectId, cap: u64, exact: bool) -> io::Result<Vec<u8>> {
        self.object(id)?;
        self.step(1)?;
        let mut budget = Budget::new(PageReadLimits {
            max_objects: 1,
            max_bytes: self.limits.max_metadata_bytes - self.result.metadata_bytes,
        });
        let raw = budget.read(self.store, id, cap, exact)?;
        self.result.metadata_bytes += budget.receipt.encoded_bytes;
        self.length(id, raw.len() as u64)?;
        Ok(raw)
    }
    fn root_bytes(&mut self, id: ObjectId, root: &Root, bytes: u64) -> io::Result<()> {
        self.object(id)?;
        self.step(1)?;
        if bytes > self.limits.max_metadata_bytes - self.result.metadata_bytes {
            return Err(invalid("typed graph byte limit exceeded"));
        }
        self.length(id, bytes)?;
        self.result.metadata_bytes += bytes;
        self.walk_root(root)
    }
    fn attr(&mut self, id: Option<ObjectId>) -> io::Result<()> {
        if let Some(id) = id {
            if !self.attrs.contains(&id) {
                codec::attrs(&self.read(id, ATTR_CAP, false)?)?;
                self.attrs.insert(id);
            }
        }
        Ok(())
    }
    fn file(&mut self, f: &Regular) -> io::Result<()> {
        self.attr(f.attrs)?;
        if let Some(&len) = self.recipes.get(&f.recipe) {
            if len != f.logical_bytes {
                return Err(invalid("typed graph has conflicting recipe lengths"));
            }
            return Ok(());
        }
        self.object(f.recipe)?;
        self.step(1)?;
        let store = self.store;
        let room = self.limits.max_metadata_bytes - self.result.metadata_bytes;
        let billed = store.with_recipe_rows(f.recipe, self.chunks, room, |recipe| {
            if recipe.logical_bytes != f.logical_bytes {
                return Err(invalid("typed graph authenticated recipe length mismatch"));
            }
            for chunk in recipe.chunks() {
                self.step(1)?;
                self.object(chunk.id)?;
                self.length(chunk.id, u64::from(chunk.bytes))?;
            }
            if self.verify_payloads {
                recipe.verify_content(store)?;
            }
            Ok(())
        })?;
        self.result.metadata_bytes += billed;
        self.length(f.recipe, billed)?;
        self.recipes.insert(f.recipe, f.logical_bytes);
        Ok(())
    }
    fn group(&mut self, id: ObjectId) -> io::Result<()> {
        if !self.groups.contains_key(&id) {
            let value = codec::group(&self.read(id, GROUP_CAP, false)?)?;
            self.file(&value.file)?;
            self.groups.insert(id, value);
        }
        Ok(())
    }
    fn target(&mut self, id: ObjectId, n: u16) -> io::Result<()> {
        if let Some(old) = self.targets.get(&id) {
            if *old != n {
                return Err(invalid("conflicting symlink lengths"));
            }
            return Ok(());
        }
        codec::target(&self.read(id, n as u64, true)?)?;
        self.targets.insert(id, n);
        Ok(())
    }
    fn page(&mut self, d: &DirRef, expected: Option<&Bounds>) -> io::Result<()> {
        if let Some(known) = self.pages.get(&d.top) {
            if known.dir != *d || expected.is_some_and(|b| Some(b) != known.bounds.as_ref()) {
                return Err(invalid("inconsistent shared typed directory edge"));
            }
            return Ok(());
        }
        let raw = self.read(d.top, MAX_PAGE_BYTES, false)?;
        let page = codec::page(&raw, d, expected)?;
        let mut children = Vec::new();
        let mut groups = Vec::new();
        let mut local = Shape::default();
        let bounds = match page {
            Page::Index(edges) => {
                let bounds = edges
                    .first()
                    .zip(edges.last())
                    .map(|(a, b)| (a.first.clone(), b.last.clone()));
                for Edge { first, last, child } in edges {
                    children.push(((child, Some((first, last))), 0));
                }
                bounds
            }
            Page::Leaf(entries) => {
                if entries.len() as u64 > self.limits.max_entries - self.result.entries {
                    return Err(invalid("typed graph entry limit exceeded"));
                }
                self.result.entries += entries.len() as u64;
                local.entries = entries.len() as u64;
                local.depth = usize::from(!entries.is_empty());
                local.path_bytes = entries.iter().map(|e| e.name.len()).max().unwrap_or(0);
                let bounds = entries
                    .first()
                    .zip(entries.last())
                    .map(|(a, b)| (a.name.clone(), b.name.clone()));
                for row in entries {
                    match row.kind {
                        Kind::Regular(f) => self.file(&f)?,
                        Kind::Directory {
                            attrs,
                            children: dir,
                            ..
                        } => {
                            self.attr(attrs)?;
                            children.push(((dir.0, None), row.name.len()));
                        }
                        Kind::Symlink { target, len } => self.target(target, len)?,
                        Kind::Linked { group } => {
                            self.group(group)?;
                            groups.push(group);
                        }
                    }
                }
                bounds
            }
        };
        self.pages.insert(
            d.top,
            PageInfo {
                dir: d.clone(),
                bounds,
                children,
                local,
                expanded: None,
                groups,
            },
        );
        Ok(())
    }
    fn primary(&mut self, root: &Root, id: ObjectId) -> io::Result<()> {
        let mut directory = root.directory.clone();
        let path = self.groups[&id].primary.clone();
        let mut parts = path.split(|&c| c == b'/').peekable();
        while let Some(name) = parts.next() {
            let limits = PageReadLimits {
                max_objects: self.limits.max_steps - self.result.steps,
                max_bytes: self.limits.max_metadata_bytes - self.result.metadata_bytes,
            };
            let r = lookup(self.store, &directory, name, limits)?;
            self.step(r.receipt.objects)?;
            self.result.metadata_bytes += r.receipt.encoded_bytes;
            match r.value.map(|e| e.kind) {
                Some(Kind::Directory { children, .. }) if parts.peek().is_some() => {
                    directory = children
                }
                Some(Kind::Linked { group }) if parts.peek().is_none() && group == id => {
                    return Ok(())
                }
                _ => {
                    return Err(invalid(
                        "canonical primary does not resolve to the hardlink group",
                    ))
                }
            }
        }
        Err(invalid("empty hardlink primary"))
    }
    // Subtree height, longest path and expanded entry counts are computed
    // once per page. A shared child contributes at every incoming binding
    // without recursively enumerating the expanded namespace.
    fn finish_page(&mut self, id: ObjectId) -> io::Result<()> {
        let info = &self.pages[&id];
        if info.expanded.is_some() {
            return Ok(());
        }
        let mut shape = info.local;
        for ((dir, _), prefix) in &info.children {
            let child = self.pages[&dir.top]
                .expanded
                .ok_or_else(|| invalid("incomplete typed subtree"))?;
            if child.entries > self.limits.max_entries - shape.entries {
                return Err(invalid("expanded typed namespace exceeds entry limit"));
            }
            shape.entries += child.entries;
            if child.depth > 0 {
                shape.depth = shape.depth.max(child.depth + usize::from(*prefix != 0));
                let bytes = if *prefix == 0 {
                    child.path_bytes
                } else {
                    *prefix + 1 + child.path_bytes
                };
                shape.path_bytes = shape.path_bytes.max(bytes);
            }
        }
        if shape.depth > 256 || shape.path_bytes > 4095 {
            return Err(invalid("expanded typed namespace path exceeds bounds"));
        }
        self.pages.get_mut(&id).unwrap().expanded = Some(shape);
        Ok(())
    }
    fn validate_links(&mut self, root: &Root, postorder: &[ObjectId]) -> io::Result<()> {
        // Reverse postorder puts every parent before its children. Propagate
        // multiplicity over compact directory DAGs without expanding paths.
        let mut uses = HashMap::from([(root.directory.top(), 1u64)]);
        let mut counts = BTreeMap::<ObjectId, u64>::new();
        for id in postorder.iter().rev() {
            let multiplicity = uses
                .remove(id)
                .ok_or_else(|| invalid("unreachable typed page"))?;
            let page = &self.pages[id];
            let steps = (page.children.len() + page.groups.len()) as u64;
            for ((child, _), _) in &page.children {
                let n = uses.entry(child.top).or_default();
                *n = n
                    .checked_add(multiplicity)
                    .ok_or_else(|| invalid("typed page multiplicity overflow"))?;
            }
            for group in &page.groups {
                let n = counts.entry(*group).or_default();
                *n = n
                    .checked_add(multiplicity)
                    .ok_or_else(|| invalid("typed hardlink count overflow"))?;
            }
            self.step(steps)?;
        }
        for (id, count) in counts {
            if self.groups[&id].links != count {
                return Err(invalid(
                    "typed hardlink count differs from reachable bindings",
                ));
            }
            self.primary(root, id)?;
        }
        Ok(())
    }
    fn walk_root(&mut self, root: &Root) -> io::Result<()> {
        self.attr(root.attrs)?;
        let mut has_groups = false;
        let mut postorder = Vec::new();
        let mut seen = HashSet::new();
        let mut active = HashSet::new();
        let mut work = vec![Work::Enter((root.directory.0.clone(), None))];
        while let Some(w) = work.pop() {
            match w {
                Work::Leave(id) => {
                    self.finish_page(id)?;
                    postorder.push(id);
                    active.remove(&id);
                    seen.insert(id);
                }
                Work::Enter((d, bounds)) => {
                    self.step(1)?;
                    self.page(&d, bounds.as_ref())?;
                    if active.contains(&d.top) {
                        return Err(invalid("typed directory cycle"));
                    }
                    if seen.contains(&d.top) {
                        continue;
                    }
                    active.insert(d.top);
                    work.push(Work::Leave(d.top));
                    let p = &self.pages[&d.top];
                    has_groups |= !p.groups.is_empty();
                    work.extend(
                        p.children
                            .iter()
                            .map(|(child, _)| Work::Enter(child.clone())),
                    );
                }
            }
        }
        let count = self.pages[&root.directory.top()].expanded.unwrap().entries;
        if count > self.limits.max_entries - self.result.logical_entries {
            return Err(invalid("typed root set exceeds logical entry limit"));
        }
        self.result.logical_entries += count;
        if has_groups {
            self.validate_links(root, &postorder)?;
        }
        Ok(())
    }
}

/// Authenticate the typed metadata closure. A retained chunk may be absent
/// locally. Repeated root operands and recipe edges do not imply new objects.
pub fn retained_roots(
    store: &Store,
    roots: &[ObjectId],
    limits: Limits,
    chunks: ChunkLimits,
) -> io::Result<Retention> {
    Ok(mark_roots(store, roots, limits, chunks, false)?.result)
}

#[derive(Debug)]
pub struct Verification {
    /// Same metadata and edge accounting that retained_roots returns.
    pub retained: Retention,
    pub verified_recipes: usize,
    /// Sum of logical lengths of distinct verified recipes across all roots.
    pub verified_logical_bytes: u64,
}

/// Authenticate the full graph and verify each distinct recipe exactly once.
/// All its chunks, canonical cut points and the assembled content digest are
/// checked in recipe order. Shared chunks still contribute to each recipe's
/// stream. max_steps charges each distinct recipe's rows, each bounded by the
/// FastCDC maximum chunk size. ChunkLimits also apply to each recipe.
/// A publisher requiring self-contained data must supply an authoritative local store.
pub fn verify_data(
    store: &Store,
    roots: &[ObjectId],
    limits: Limits,
    chunks: ChunkLimits,
) -> io::Result<Verification> {
    let mark = mark_roots(store, roots, limits, chunks, true)?;
    let verified_logical_bytes = mark.recipes.values().try_fold(0u64, |total, &size| {
        total
            .checked_add(size)
            .ok_or_else(|| invalid("verified recipe byte count overflow"))
    })?;
    Ok(Verification {
        retained: mark.result,
        verified_recipes: mark.recipes.len(),
        verified_logical_bytes,
    })
}

fn mark_roots<'s>(
    store: &'s Store,
    roots: &[ObjectId],
    limits: Limits,
    chunks: ChunkLimits,
    verify_payloads: bool,
) -> io::Result<Mark<'s>> {
    if roots.len() > 256 {
        return Err(invalid("too many typed paged roots"));
    }
    let mut mark = Mark::new(store, limits, chunks, verify_payloads)?;
    for id in roots.iter().copied().collect::<BTreeSet<_>>() {
        let root = codec::root(&mark.read(id, ROOT_BYTES, true)?)?;
        mark.walk_root(&root)?;
    }
    Ok(mark)
}

pub(super) fn check_pending(
    store: &Store,
    root: &Root,
    bytes: &[u8],
    limits: Limits,
    chunks: ChunkLimits,
) -> io::Result<()> {
    let mut mark = Mark::new(store, limits, chunks, false)?;
    mark.root_bytes(ObjectId::try_of(bytes)?, root, bytes.len() as u64)
}
