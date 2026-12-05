//! Align unambiguous exact-content moves before merging independent fields.
//! Equal bytes do not establish shared inode identity: hard-link membership is
//! retained separately, and ambiguous duplicate candidates are never paired.
use super::{group_id, Data, Group, Node};
use casfs_core::ObjectId;
use std::{collections::{BTreeMap, BTreeSet}, io};

type Tree = BTreeMap<Vec<u8>, Node>;
type Moves = BTreeMap<Vec<u8>, (Vec<u8>, bool)>;
type Conflicts = BTreeMap<Vec<u8>, &'static str>;

// Only outermost removed/added directories are candidates. This bounds total
// subtree hashing to the input size and prevents nested contradictory moves.
fn directories(tree: &Tree, other: &Tree) -> Vec<Vec<u8>> {
    let mut roots = BTreeSet::new();
    for (path, node) in tree {
        if node.data != Data::Directory || other.contains_key(path) { continue; }
        if !covered(&roots, path) { roots.insert(path.clone()); }
    }
    roots.into_iter().collect()
}

fn covered(roots: &BTreeSet<Vec<u8>>, path: &[u8]) -> bool {
    roots.contains(path) || path.iter().enumerate().any(|(i, b)|
        *b == b'/' && roots.contains(&path[..i]))
}

fn subtree<'a>(tree: &'a Tree, root: &[u8]) -> impl Iterator<Item = (&'a Vec<u8>, &'a Node)> {
    let mut prefix = root.to_vec();
    prefix.push(b'/');
    tree.get_key_value(root).into_iter().chain(tree.range(prefix.clone()..)
        .take_while(move |(path, _)| path.starts_with(&prefix)))
}

fn signature(tree: &Tree, root: &[u8]) -> io::Result<Option<ObjectId>> {
    let mut bytes = b"CASFS-RENAME-SUBTREE-1".to_vec();
    let mut groups = BTreeMap::<ObjectId, (usize, usize)>::new();
    for (path, node) in subtree(tree, root) {
        let relative = &path[root.len()..];
        bytes.extend_from_slice(&(relative.len() as u32).to_be_bytes());
        bytes.extend_from_slice(relative);
        bytes.extend_from_slice(&node.mode.to_be_bytes());
        match &node.data {
            Data::Directory => bytes.push(0),
            Data::Regular(id) => { bytes.push(1); bytes.extend_from_slice(id.to_string().as_bytes()); },
            Data::Symlink(target) => {
                bytes.push(2);
                bytes.extend_from_slice(&(target.len() as u32).to_be_bytes());
                bytes.extend_from_slice(target);
            },
        }
        if let Some(group) = node.group {
            let next = groups.len();
            let value = groups.entry(group.id).or_insert((next, 0));
            bytes.extend_from_slice(&(value.0 as u32).to_be_bytes());
            value.1 += 1;
        }
    }
    // A move containing just part of a hard-link group needs evidence outside
    // this subtree. Leave it to the ordinary conservative topology conflict.
    for (_, node) in subtree(tree, root) {
        if let Some(group) = node.group {
            if groups[&group.id].1 != group.count { return Ok(None); }
        }
    }
    ObjectId::try_of(&bytes).map(Some)
}

fn detect(base: &Tree, side: &Tree) -> io::Result<Moves> {
    let mut removed = BTreeMap::<ObjectId, Vec<Vec<u8>>>::new();
    let mut added = BTreeMap::<ObjectId, Vec<Vec<u8>>>::new();
    for root in directories(base, side) {
        if let Some(id) = signature(base, &root)? { removed.entry(id).or_default().push(root); }
    }
    for root in directories(side, base) {
        if let Some(id) = signature(side, &root)? { added.entry(id).or_default().push(root); }
    }
    let mut moves = Moves::new();
    for (id, sources) in removed {
        if let Some(destinations) = added.get(&id) {
            if sources.len() == 1 && destinations.len() == 1 {
                moves.insert(sources[0].clone(), (destinations[0].clone(), true));
            }
        }
    }
    let moved_sources = moves.keys().cloned().collect();
    let moved_targets = moves.values().map(|(path, _)| path.clone()).collect();
    let mut old_files = BTreeMap::<Data, Vec<Vec<u8>>>::new();
    let mut new_files = BTreeMap::<Data, Vec<Vec<u8>>>::new();
    for (path, node) in base {
        if !side.contains_key(path) && !covered(&moved_sources, path)
            && node.group.is_some_and(|g| g.count == 1) {
            old_files.entry(node.data.clone()).or_default().push(path.clone());
        }
    }
    for (path, node) in side {
        if !base.contains_key(path) && !covered(&moved_targets, path)
            && node.group.is_some_and(|g| g.count == 1) {
            new_files.entry(node.data.clone()).or_default().push(path.clone());
        }
    }
    for (data, sources) in old_files {
        if let Some(destinations) = new_files.get(&data) {
            if sources.len() == 1 && destinations.len() == 1 {
                moves.insert(sources[0].clone(), (destinations[0].clone(), false));
            }
        }
    }
    Ok(moves)
}

fn relocate(tree: &mut Tree, moves: &Moves, conflicts: &mut Conflicts) -> io::Result<()> {
    let mut result = Tree::new();
    for (path, node) in std::mem::take(tree) {
        let mut destination = path.clone();
        let found = moves.get_key_value(&path).or_else(|| {
            path.iter().enumerate().rev().filter(|(_, b)| **b == b'/')
                .find_map(|(i, _)| moves.get_key_value(&path[..i]).filter(|(_, (_, directory))| *directory))
        });
        if let Some((source, (target, _))) = found {
                destination = target.clone();
                destination.extend_from_slice(&path[source.len()..]);
        }
        if result.insert(destination.clone(), node).is_some() {
            conflicts.insert(destination, "rename-obstruction");
        }
    }
    let mut names = BTreeMap::<ObjectId, Vec<&[u8]>>::new();
    for (path, node) in &result {
        if let Some(group) = node.group { names.entry(group.id).or_default().push(path); }
    }
    let groups = names.iter().map(|(id, names)| {
        Ok((*id, Group { id: group_id(names)?, count: names.len() }))
    }).collect::<io::Result<BTreeMap<_, _>>>()?;
    drop(names);
    for node in result.values_mut() {
        if let Some(group) = node.group { node.group = Some(groups[&group.id]); }
    }
    *tree = result;
    Ok(())
}

pub(super) fn align(base: &mut Tree, ours: &mut Tree, theirs: &mut Tree,
    conflicts: &mut Conflicts) -> io::Result<()> {
    let left = detect(base, ours)?;
    let right = detect(base, theirs)?;
    let mut moves = left.clone();
    for (source, destination) in &right {
        match moves.get(source) {
            Some(previous) if previous != destination => {
                conflicts.insert(source.clone(), "rename-rename");
            },
            None => { moves.insert(source.clone(), destination.clone()); },
            _ => (),
        }
    }
    for source in moves.keys() {
        if (!left.contains_key(source) && !ours.contains_key(source))
            || (!right.contains_key(source) && !theirs.contains_key(source)) {
            conflicts.insert(source.clone(), "rename-delete");
        }
    }
    // Do not guess which rename owns an overlapping source prefix. This can
    // occur when both sides moved different levels of the same directory tree.
    for source in moves.keys() {
        if source.iter().enumerate().any(|(i, b)| *b == b'/'
            && moves.get(&source[..i]).is_some_and(|(_, directory)| *directory)) {
            conflicts.insert(source.clone(), "rename-overlap");
        }
    }
    if !conflicts.is_empty() || moves.is_empty() { return Ok(()); }
    relocate(base, &moves, conflicts)?;
    relocate(ours, &moves, conflicts)?;
    relocate(theirs, &moves, conflicts)
}
