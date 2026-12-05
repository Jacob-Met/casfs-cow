//! A generation is a verified full manifest or a verified patch naming one parent.
//! The patch has an eight-byte version header, 32-byte parent ID, root mode u16,
//! and edit count u64 (all integers big-endian). Sorted length-prefixed raw paths
//! precede a delete tag (0) or a v1 entry. Alias payloads are primary *paths*
//! because indexes can shift after unrelated path insertions and deletions.
use super::{
    codec::{self, BoundedBytes, Decoder},
    *,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Write,
    rc::Rc,
};

const DELTA_MAGIC: &[u8; 8] = b"CASFSD\0\x01";
const XATTR_DELTA: &[u8; 8] = b"CASFSD\0\x02";
const MAX_CHAIN: usize = 64;
pub(super) const MAX_CHAIN_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Eq, PartialEq)]
enum Value {
    Node(EntryKind),
    Alias(Rc<[u8]>),
}
type Tree = BTreeMap<Rc<[u8]>, Value>;

fn path_tree(entries: impl IntoIterator<Item = Entry>) -> Tree {
    let mut nodes = Tree::new();
    let mut paths: Vec<Rc<[u8]>> = Vec::new();
    for entry in entries {
        let value = match entry.kind {
            EntryKind::Alias { primary } => Value::Alias(paths[primary].clone()),
            other => Value::Node(other),
        };
        let path = Rc::<[u8]>::from(entry.path);
        paths.push(path.clone());
        nodes.insert(path, value);
    }
    nodes
}

fn indexed_tree(mode: u16, nodes: Tree) -> io::Result<Manifest> {
    if nodes.len() > MAX_ENTRIES {
        return Err(invalid("delta tree exceeds entry limit"));
    }
    let mut indices = HashMap::with_capacity(nodes.len());
    let mut entries = Vec::with_capacity(nodes.len());
    for (path, value) in nodes {
        let kind = match value {
            Value::Node(kind) => kind,
            Value::Alias(target) => {
                let primary = *indices
                    .get(target.as_ref())
                    .ok_or_else(|| invalid("missing or forward delta alias"))?;
                EntryKind::Alias { primary }
            }
        };
        indices.insert(path.clone(), entries.len());
        entries.push(Entry {
            path: path.as_ref().to_vec(),
            kind,
        });
    }
    Manifest::from_entries(mode, entries)
}

fn read_path<'a>(input: &mut Decoder<'a>) -> io::Result<&'a [u8]> {
    let path = input.bytes()?;
    if !codec::valid_path(path) {
        return Err(invalid("invalid delta path"));
    }
    Ok(path)
}

fn read_value(input: &mut Decoder<'_>, tag: u8) -> io::Result<Value> {
    let kind = match tag {
        1 => EntryKind::Directory {
            mode: input.mode()?,
        },
        2 => EntryKind::Regular {
            mode: input.mode()?,
            id: ObjectId(input.array()?),
        },
        3 => {
            let mode = input.mode()?;
            let target = input.bytes()?;
            if mode != 0o777 || target.contains(&0) {
                return Err(invalid("invalid delta symlink"));
            }
            EntryKind::Symlink {
                mode,
                target: target.to_vec(),
            }
        }
        4 => return Ok(Value::Alias(Rc::from(read_path(input)?))),
        _ => return Err(invalid("unknown delta edit")),
    };
    Ok(Value::Node(kind))
}

fn write_value(out: &mut impl Write, value: Option<&Value>) -> io::Result<()> {
    match value {
        None => out.write_all(&[0]),
        Some(Value::Alias(primary)) => {
            out.write_all(&[4])?;
            codec::write_bytes(out, primary)
        }
        Some(Value::Node(EntryKind::Directory { mode })) => {
            out.write_all(&[1])?;
            out.write_all(&mode.to_be_bytes())
        }
        Some(Value::Node(EntryKind::Regular { mode, id })) => {
            out.write_all(&[2])?;
            out.write_all(&mode.to_be_bytes())?;
            out.write_all(&id.0)
        }
        Some(Value::Node(EntryKind::Symlink { mode, target })) => {
            out.write_all(&[3])?;
            out.write_all(&mode.to_be_bytes())?;
            codec::write_bytes(out, target)
        }
        Some(Value::Node(EntryKind::Alias { .. })) => Err(invalid("unresolved alias index")),
    }
}

struct Patch<'a> {
    parent: ObjectId,
    root_mode: u16,
    count: usize,
    xattrs: bool,
    input: Decoder<'a>,
}

impl<'a> Patch<'a> {
    fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let mut input = Decoder(bytes);
        let magic = input.take(8)?;
        if magic != DELTA_MAGIC && magic != XATTR_DELTA {
            return Err(invalid("unknown generation format"));
        }
        let parent = ObjectId(input.array()?);
        let root_mode = input.mode()?;
        let count = input.index()?;
        // Different trees can have completely disjoint entry sets.
        if count > 2 * MAX_ENTRIES || count > input.0.len() / 6 {
            return Err(invalid("invalid delta edit count"));
        }
        Ok(Self {
            parent,
            root_mode,
            count,
            xattrs: magic == XATTR_DELTA,
            input,
        })
    }

    fn apply(mut self, mut base: Manifest) -> io::Result<Manifest> {
        if self.count == 0 && self.root_mode == base.root_mode && !self.xattrs {
            return Err(invalid("redundant empty delta"));
        }
        let mut attrs = std::mem::take(&mut base.xattrs);
        let mut nodes = path_tree(base.entries);
        let mut previous: &[u8] = &[];
        for _ in 0..self.count {
            let path = read_path(&mut self.input)?;
            if path <= previous {
                return Err(invalid("duplicate or unordered delta path"));
            }
            let tag = self.input.array::<1>()?[0];
            if tag == 0 {
                if nodes.remove(path).is_none() {
                    return Err(invalid("delta deletes absent path"));
                }
            } else {
                let value = read_value(&mut self.input, tag)?;
                if nodes.get(path) == Some(&value) {
                    return Err(invalid("redundant delta edit"));
                }
                nodes.insert(Rc::from(path), value);
            }
            previous = path;
        }
        if self.xattrs { xattrs::read_rows(&mut self.input, &mut attrs, true)?; }
        if !self.input.0.is_empty() {
            return Err(invalid("trailing delta bytes"));
        }
        let manifest = indexed_tree(self.root_mode, nodes)?;
        if attrs.is_empty() { Ok(manifest) } else { manifest.with_xattrs(attrs) }
    }
}

pub(crate) struct Resolved {
    pub(super) manifest: Manifest,
    pub(super) generations: Vec<ObjectId>,
    depth: usize,
    bytes: usize,
}

pub(super) fn load(store: &Store, id: ObjectId) -> io::Result<Resolved> {
    load_with_limits(store, id, MetadataReadLimits::default())
}

pub(super) fn load_with_limits(
    store: &Store,
    id: ObjectId,
    limits: MetadataReadLimits,
) -> io::Result<Resolved> {
    let mut budget = metadata::ReadBudget::new(limits);
    resolve_history(id, |object| budget.read(store, object), |_, _| Ok(()))
        .map_err(|(_, error)| error)
}

impl From<Resolved> for LoadedMetadata {
    fn from(value: Resolved) -> Self {
        Self {
            manifest: value.manifest,
            generations: value.generations,
            encoded_bytes: value.bytes as u64,
        }
    }
}

/// Replay the canonical decoder for both normal opens and local inspection.
/// Preserve the failing object identity, including errors applying a delta.
pub(crate) fn resolve_history(
    mut id: ObjectId,
    mut read: impl FnMut(ObjectId) -> io::Result<Rc<Vec<u8>>>,
    mut visit: impl FnMut(ObjectId, &Manifest) -> io::Result<()>,
) -> Result<Resolved, (ObjectId, io::Error)> {
    let mut history = Vec::new();
    let mut seen = HashSet::new();
    let mut generations = Vec::new();
    let mut total = 0;
    let mut manifest = loop {
        if !seen.insert(id) {
            return Err((id, invalid("cycle in generation chain")));
        }
        generations.push(id);
        let bytes = read(id).map_err(|e| (id, e))?;
        total += bytes.len();
        if total > MAX_CHAIN_BYTES {
            return Err((id, invalid("generation history exceeds 128 MiB")));
        }
        if bytes.starts_with(MAGIC) || bytes.starts_with(XATTR_MAGIC) {
            break Manifest::decode(&bytes).map_err(|e| (id, e))?;
        }
        if history.len() == MAX_CHAIN {
            return Err((id, invalid("generation history exceeds 64 delta levels")));
        }
        let parent = Patch::parse(&bytes).map_err(|e| (id, e))?.parent;
        history.push((id, bytes));
        id = parent;
    };
    visit(id, &manifest).map_err(|e| (id, e))?;
    let depth = history.len();
    for (patch_id, bytes) in history.into_iter().rev() {
        manifest = Patch::parse(&bytes)
            .and_then(|patch| patch.apply(manifest))
            .map_err(|e| (patch_id, e))?;
        visit(patch_id, &manifest).map_err(|e| (patch_id, e))?;
    }
    Ok(Resolved {
        manifest,
        generations,
        depth,
        bytes: total,
    })
}

pub(super) fn store_delta(
    after: &Manifest,
    store: &Store,
    parent: ObjectId,
) -> io::Result<ObjectId> {
    let _ancestry = store.mutation_lease()?;
    let mut before = load(store, parent)?;
    if &before.manifest == after {
        return Ok(parent);
    }
    if before.depth == MAX_CHAIN {
        return Err(invalid("generation history exceeds 64 delta levels"));
    }
    let old_attrs = std::mem::take(&mut before.manifest.xattrs);
    let mut attr_edits = BTreeMap::new();
    for path in old_attrs.keys() {
        if !after.xattrs.contains_key(path) { attr_edits.insert(path, None); }
    }
    for (path, row) in &after.xattrs {
        if old_attrs.get(path) != Some(row) { attr_edits.insert(path, Some(row)); }
    }
    let old = path_tree(before.manifest.entries);
    let new = path_tree(after.entries.iter().cloned());
    let mut edits = BTreeMap::new();
    for path in old.keys() {
        if !new.contains_key(path) {
            edits.insert(path, None);
        }
    }
    for (path, value) in &new {
        if old.get(path) != Some(value) {
            edits.insert(path, Some(value));
        }
    }

    let mut output = BoundedBytes(Vec::new());
    output.write_all(if attr_edits.is_empty() { DELTA_MAGIC } else { XATTR_DELTA })?;
    output.write_all(&parent.0)?;
    output.write_all(&after.root_mode.to_be_bytes())?;
    output.write_all(&(edits.len() as u64).to_be_bytes())?;
    for (path, value) in edits {
        codec::write_bytes(&mut output, path)?;
        write_value(&mut output, value)?;
    }
    if !attr_edits.is_empty() { xattrs::write_rows(&mut output, attr_edits.len(), attr_edits.into_iter())?; }
    if before.bytes + output.0.len() > MAX_CHAIN_BYTES {
        return Err(invalid("generation history exceeds 128 MiB"));
    }
    store.put_held(&output.0)
}
