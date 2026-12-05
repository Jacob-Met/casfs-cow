//! Three-way merge of canonical directory trees and inode link topology.
use casfs_core::{manifest::{Entry, EntryKind, Manifest, ManifestXattrs, UserXattrs}, ObjectId};
use std::{collections::{BTreeMap, BTreeSet, HashMap}, io, sync::Arc};
mod rename;
mod publication;
pub use publication::{commit, CommitResult};
#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Conflict {
    pub path: Vec<u8>,
    pub reason: &'static str,
}

#[derive(Debug)]
pub struct MergeResult {
    pub manifest: Option<Manifest>,
    pub conflicts: Vec<Conflict>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Data { Directory, Regular(ObjectId), Symlink(Arc<[u8]>) }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Group { id: ObjectId, count: usize }

#[derive(Clone, Debug, Eq, PartialEq)]
struct Node { mode: u16, data: Data, group: Option<Group>, xattrs: Arc<UserXattrs> }

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn group_id(names: &[&[u8]]) -> io::Result<ObjectId> {
    let size = names.iter().try_fold(12usize, |sum, path| {
        sum.checked_add(4 + path.len()).ok_or_else(|| invalid("link group size overflow"))
    })?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).map_err(io::Error::other)?;
    bytes.extend_from_slice(b"CASFS-LINK-1");
    for path in names {
        bytes.extend_from_slice(&(path.len() as u32).to_be_bytes());
        bytes.extend_from_slice(path);
    }
    ObjectId::try_of(&bytes)
}

fn normalize(manifest: &Manifest) -> io::Result<BTreeMap<Vec<u8>, Node>> {
    let empty = Arc::new(UserXattrs::new());
    let mut members = HashMap::<usize, Vec<&[u8]>>::new();
    for (i, entry) in manifest.entries().iter().enumerate() {
        let primary = match entry.kind {
            EntryKind::Directory { .. } => continue,
            EntryKind::Alias { primary } if primary < i => primary,
            EntryKind::Alias { .. } => return Err(invalid("forward merge alias")),
            _ => i,
        };
        members.entry(primary).or_default().push(&entry.path);
    }
    let mut groups = HashMap::new();
    groups.try_reserve(members.len()).map_err(io::Error::other)?;
    for (index, names) in members {
        groups.insert(index, Group { id: group_id(&names)?, count: names.len() });
    }
    let mut primary = HashMap::<usize, Node>::new();
    primary.try_reserve(groups.len()).map_err(io::Error::other)?;
    let mut tree = BTreeMap::new();
    for (index, entry) in manifest.entries().iter().enumerate() {
        let attrs = || manifest.xattrs(&entry.path).map(|a| Arc::new(a.clone()))
            .unwrap_or_else(|| Arc::clone(&empty));
        let node = match &entry.kind {
            EntryKind::Alias { primary: index } => primary.get(index)
                .cloned().ok_or_else(|| invalid("merge alias lacks primary"))?,
            EntryKind::Directory { mode } => Node { mode: *mode, data: Data::Directory, group: None, xattrs: attrs() },
            EntryKind::Regular { mode, id } => Node {
                mode: *mode, data: Data::Regular(*id), group: groups.get(&index).copied(), xattrs: attrs(),
            },
            EntryKind::Symlink { mode, target } => Node {
                mode: *mode, data: Data::Symlink(Arc::from(target.as_slice())),
                group: groups.get(&index).copied(),
                xattrs: attrs(),
            },
        };
        if !matches!(entry.kind, EntryKind::Alias { .. } | EntryKind::Directory { .. }) {
            primary.insert(index, node.clone());
        }
        tree.insert(entry.path.clone(), node);
    }
    Ok(tree)
}

fn choose<T: Eq + Clone>(base: &T, ours: &T, theirs: &T) -> Option<T> {
    if ours == theirs || theirs == base { Some(ours.clone()) }
    else if ours == base { Some(theirs.clone()) }
    else { None }
}

fn conflict_result(conflicts: BTreeMap<Vec<u8>, &'static str>) -> MergeResult {
    MergeResult { manifest: None, conflicts: conflicts.into_iter()
        .map(|(path, reason)| Conflict { path, reason }).collect() }
}

fn merge_node(base: &Node, ours: &Node, theirs: &Node) -> Result<Node, &'static str> {
    let kind = |v: &Data| match v {
        Data::Directory => 1, Data::Regular(_) => 2, Data::Symlink(_) => 3,
    };
    if kind(&base.data) != kind(&ours.data) || kind(&base.data) != kind(&theirs.data) {
        return Err("type-change");
    }
    Ok(Node {
        data: choose(&base.data, &ours.data, &theirs.data).ok_or("content-change")?,
        mode: choose(&base.mode, &ours.mode, &theirs.mode).ok_or("mode-change")?,
        group: choose(&base.group, &ours.group, &theirs.group).ok_or("link-topology")?,
        xattrs: Arc::new(merge_xattrs(&base.xattrs, &ours.xattrs, &theirs.xattrs)?),
    })
}

fn merge_xattrs(base: &UserXattrs, ours: &UserXattrs, theirs: &UserXattrs) -> Result<UserXattrs, &'static str> {
    let names: BTreeSet<_> = base.keys().chain(ours.keys()).chain(theirs.keys()).collect();
    let mut merged = UserXattrs::new();
    for name in names {
        match choose(&base.get(name), &ours.get(name), &theirs.get(name)) {
            Some(Some(value)) => { merged.insert(name.clone(), value.clone()); },
            Some(None) => (),
            None => return Err("xattr-change"),
        }
    }
    Ok(merged)
}

/// Merge independent fields and retain complete hard-link groups. Conflicts
/// contain raw paths in byte order; no output manifest exists on conflict.
pub fn three_way(base: &Manifest, ours: &Manifest, theirs: &Manifest) -> io::Result<MergeResult> {
    let mut conflicts = BTreeMap::new();
    let root = choose(&base.root_mode(), &ours.root_mode(), &theirs.root_mode());
    if root.is_none() { conflicts.insert(Vec::new(), "root-mode"); }
    let empty = UserXattrs::new();
    let root_attrs = match merge_xattrs(base.xattrs(&[]).unwrap_or(&empty),
        ours.xattrs(&[]).unwrap_or(&empty), theirs.xattrs(&[]).unwrap_or(&empty)) {
        Ok(attrs) => attrs,
        Err(reason) => { conflicts.insert(Vec::new(), reason); UserXattrs::new() },
    };
    let mut base = normalize(base)?;
    let mut ours = normalize(ours)?;
    let mut theirs = normalize(theirs)?;
    rename::align(&mut base, &mut ours, &mut theirs, &mut conflicts)?;
    if !conflicts.is_empty() { return Ok(conflict_result(conflicts)); }
    let paths: BTreeSet<_> = base.keys().chain(ours.keys()).chain(theirs.keys()).collect();
    let mut merged = BTreeMap::new();
    for path in paths {
        let b = base.get(path).cloned();
        let o = ours.get(path).cloned();
        let t = theirs.get(path).cloned();
        let selected = if let Some(value) = choose(&b, &o, &t) { value }
        else {
            match (b.as_ref(), o.as_ref(), t.as_ref()) {
                (Some(b), Some(o), Some(t)) => match merge_node(b, o, t) {
                    Ok(node) => Some(node),
                    Err(reason) => { conflicts.insert(path.clone(), reason); None }
                },
                (None, Some(_), Some(_)) => { conflicts.insert(path.clone(), "add-add"); None },
                _ => { conflicts.insert(path.clone(), "delete-change"); None },
            }
        };
        if let Some(node) = selected { merged.insert(path.clone(), node); }
    }
    if !conflicts.is_empty() { return Ok(conflict_result(conflicts)); }
    assemble(root.expect("root was checked"), root_attrs, merged)
}

fn assemble(root_mode: u16, root_attrs: UserXattrs, tree: BTreeMap<Vec<u8>, Node>) -> io::Result<MergeResult> {
    let mut conflicts = BTreeMap::new();
    let mut groups = HashMap::<ObjectId, Vec<(&[u8], &Node)>>::new();
    for (path, node) in &tree {
        if let Some(split) = path.iter().rposition(|b| *b == b'/') {
            if !tree.get(&path[..split]).is_some_and(|n| n.data == Data::Directory) {
                conflicts.insert(path.clone(), "parent-obstruction");
            }
        }
        if let Some(group) = node.group {
            groups.entry(group.id).or_default().push((path, node));
        }
    }
    for members in groups.values() {
        let first = members[0].1;
        let group = first.group.expect("grouped node");
        let names: Vec<&[u8]> = members.iter().map(|(path, _)| *path).collect();
        if group.count != members.len() || group_id(&names)? != group.id
            || members.iter().any(|(_, node)| *node != first)
        {
            for (path, _) in members {
                conflicts.insert(path.to_vec(), "link-topology");
            }
        }
    }
    if !conflicts.is_empty() { return Ok(conflict_result(conflicts)); }
    drop(groups);
    let mut first = HashMap::<ObjectId, usize>::new();
    let mut entries = Vec::new();
    let mut attrs = ManifestXattrs::new();
    if !root_attrs.is_empty() { attrs.insert(Vec::new(), root_attrs); }
    entries.try_reserve_exact(tree.len()).map_err(io::Error::other)?;
    for (path, node) in tree {
        let kind = match node.group.and_then(|group| first.get(&group.id).copied()) {
            Some(primary) => EntryKind::Alias { primary },
            None => {
                if let Some(group) = node.group { first.insert(group.id, entries.len()); }
                match node.data {
                    Data::Directory => EntryKind::Directory { mode: node.mode },
                    Data::Regular(id) => EntryKind::Regular { mode: node.mode, id },
                    Data::Symlink(target) => EntryKind::Symlink {
                        mode: node.mode, target: target.to_vec(),
                    },
                }
            },
        };
        if !matches!(kind, EntryKind::Alias { .. }) && !node.xattrs.is_empty() {
            attrs.insert(path.clone(), (*node.xattrs).clone());
        }
        entries.push(Entry { path, kind });
    }
    Ok(MergeResult { manifest: Some(Manifest::from_entries(root_mode, entries)?.with_xattrs(attrs)?), conflicts: Vec::new() })
}
