//! Normalized content-defined file chunks and an immutable, ordered directory DAG.
use casfs_core::ObjectId;
use std::collections::{BTreeMap, HashMap, HashSet};

pub type Digest = ObjectId;

const MIN: usize = 2048;
const TARGET: usize = 8192;
const MAX: usize = 32768;

const fn gear_table() -> [u64; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut x = (i as u64 + 1).wrapping_mul(0x9e3779b97f4a7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
        table[i] = x ^ (x >> 31);
        i += 1;
    }
    table
}
const GEAR: [u64; 256] = gear_table();

/// Cut less frequently before 8 KiB and more frequently afterwards.
pub fn chunks(mut input: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if input.is_empty() {
            return None;
        }
        let mut end = input.len().min(MAX);
        let mut gear = 0u64;
        for (offset, &byte) in input[..end].iter().enumerate().skip(MIN - 1) {
            gear = (gear << 1).wrapping_add(GEAR[byte as usize]);
            let mask = if offset + 1 < TARGET { 16383 } else { 4095 };
            if gear & mask == 0 {
                end = offset + 1;
                break;
            }
        }
        let (chunk, rest) = input.split_at(end);
        input = rest;
        Some(chunk)
    })
}

fn encode_field(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u64).to_be_bytes());
    buf.extend_from_slice(field);
}

pub fn file_id(data: &[u8]) -> Digest {
    let mut manifest = b"casfs-prolly-file-v1\0".to_vec();
    for chunk in chunks(data) {
        manifest.extend_from_slice(&(chunk.len() as u64).to_be_bytes());
        manifest.extend_from_slice(Digest::of(chunk).to_string().as_bytes());
    }
    Digest::of(&manifest)
}

enum NodeData {
    Entry(Digest),
    Children(Vec<Digest>),
}

struct Node {
    first: Vec<u8>,
    height: u32,
    data: NodeData,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Change {
    pub name: Vec<u8>,
    pub before: Option<Digest>,
    pub after: Option<Digest>,
}

#[derive(Default)]
pub struct Diff {
    pub changes: Vec<Change>,
    /// Number of unequal internal nodes expanded by the ordered Merkle walk.
    pub expanded: usize,
}

/// Snapshots retain immutable, hash-addressed nodes for the lifetime of the store.
#[derive(Default)]
pub struct Directory {
    nodes: HashMap<Digest, Node>,
    snapshots: HashSet<Digest>,
    head: Option<Digest>,
}

impl Directory {
    /// Names are arbitrary bytes. The ordered map gives each name one value.
    pub fn commit(&mut self, entries: &BTreeMap<Vec<u8>, Digest>) -> Digest {
        let mut level = Vec::with_capacity(entries.len());
        for (name, file) in entries {
            let mut buf = b"casfs-prolly-entry-v1\0".to_vec();
            encode_field(&mut buf, name);
            buf.extend_from_slice(file.to_string().as_bytes());
            let id = Digest::of(&buf);
            self.nodes.entry(id).or_insert_with(|| Node {
                height: 0,
                first: name.clone(),
                data: NodeData::Entry(*file),
            });
            level.push(id);
        }

        let mut height = 1u32;
        loop {
            let mut next = Vec::new();
            let mut group = Vec::new();
            for child in level {
                group.push(child);
                // Boundaries depend on the key and level, so chunks re-align after
                // insertions and file-content edits preserve the entire grouping.
                if group.len() >= 2 {
                    let key = &self.nodes[&child].first;
                    let mut seed = height.to_be_bytes().to_vec();
                    seed.extend_from_slice(key);
                    let pivot = Digest::of(&seed).to_string();
                    if group.len() == 64 || pivot.as_bytes()[0] == b'0' {
                        next.push(self.branch(height, std::mem::take(&mut group)));
                    }
                }
            }
            if !group.is_empty() || next.is_empty() {
                next.push(self.branch(height, group));
            }
            if next.len() == 1 {
                let root = next[0];
                self.snapshots.insert(root);
                self.head = Some(root);
                return root;
            }
            level = next;
            height += 1;
        }
    }

    fn branch(&mut self, height: u32, children: Vec<Digest>) -> Digest {
        let mut buf = b"casfs-prolly-branch-v1\0".to_vec();
        buf.extend_from_slice(&height.to_be_bytes());
        for child in &children {
            buf.extend_from_slice(child.to_string().as_bytes());
        }
        let id = Digest::of(&buf);
        if !self.nodes.contains_key(&id) {
            let first = children
                .first()
                .map(|c| self.nodes[c].first.clone())
                .unwrap_or_default();
            self.nodes.insert(
                id,
                Node {
                    first,
                    height,
                    data: NodeData::Children(children),
                },
            );
        }
        id
    }

    pub fn head(&self) -> Option<Digest> {
        self.head
    }

    pub fn rollback(&mut self, root: Digest) -> bool {
        if !self.snapshots.contains(&root) {
            return false;
        }
        self.head = Some(root);
        true
    }

    pub fn get(&self, root: Digest, name: &[u8]) -> Option<Digest> {
        if !self.snapshots.contains(&root) {
            return None;
        }
        let mut id = root;
        loop {
            let node = &self.nodes[&id];
            match &node.data {
                NodeData::Entry(value) => return (node.first == name).then_some(*value),
                NodeData::Children(children) => {
                    let end = children.partition_point(|c| self.nodes[c].first.as_slice() <= name);
                    id = *children.get(end.checked_sub(1)?)?;
                }
            }
        }
    }

    /// Visit the divergent frontiers, skipping equal subtrees even if a split
    /// has shifted their position or the two roots have different heights.
    pub fn diff(&self, before: Digest, after: Digest) -> Option<Diff> {
        if !self.snapshots.contains(&before) || !self.snapshots.contains(&after) {
            return None;
        }
        let mut left = vec![before];
        let mut right = vec![after];
        let mut diff = Diff::default();
        while !left.is_empty() || !right.is_empty() {
            match (left.last(), right.last()) {
                (Some(a), Some(b)) if a == b => {
                    left.pop();
                    right.pop();
                }
                (Some(a), Some(b)) => {
                    let a = &self.nodes[a];
                    let b = &self.nodes[b];
                    match a.first.cmp(&b.first) {
                        std::cmp::Ordering::Less => self.advance(&mut left, true, &mut diff),
                        std::cmp::Ordering::Greater => self.advance(&mut right, false, &mut diff),
                        std::cmp::Ordering::Equal => {
                            if let (NodeData::Entry(x), NodeData::Entry(y)) = (&a.data, &b.data) {
                                diff.changes.push(Change {
                                    name: a.first.clone(),
                                    before: Some(*x),
                                    after: Some(*y),
                                });
                                left.pop();
                                right.pop();
                            } else {
                                if a.height >= b.height {
                                    self.advance(&mut left, true, &mut diff);
                                }
                                if b.height >= a.height {
                                    self.advance(&mut right, false, &mut diff);
                                }
                            }
                        }
                    }
                }
                (Some(_), None) => self.advance(&mut left, true, &mut diff),
                (None, Some(_)) => self.advance(&mut right, false, &mut diff),
                (None, None) => break,
            }
        }
        Some(diff)
    }

    fn advance(&self, stack: &mut Vec<Digest>, before: bool, diff: &mut Diff) {
        let node = &self.nodes[&stack.pop().expect("nonempty diff frontier")];
        match &node.data {
            NodeData::Children(children) => {
                stack.extend(children.iter().rev().copied());
                diff.expanded += 1;
            }
            NodeData::Entry(file) => diff.changes.push(Change {
                name: node.first.clone(),
                before: before.then_some(*file),
                after: (!before).then_some(*file),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{hint::black_box, time::Instant};

    #[test]
    fn prepend_retains_content_boundaries() {
        let mut seed = 179u64;
        let data: Vec<u8> = (0..2_000_000)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let mut prepended = vec![0xff];
        prepended.extend_from_slice(&data);
        let originals: HashSet<_> = chunks(&data).map(Digest::of).collect();
        let after: Vec<_> = chunks(&prepended).collect();
        assert_eq!(after.concat(), prepended);
        assert!(after.iter().all(|c| c.len() <= MAX));
        assert!(after[..after.len() - 1].iter().all(|c| c.len() >= MIN));
        let retained: usize = after
            .iter()
            .filter(|c| originals.contains(&Digest::of(c)))
            .map(|c| c.len())
            .sum();
        println!("prepend retained {} / {} bytes", retained, data.len());
        assert!(retained > data.len() * 95 / 100);
        assert_eq!(chunks(&[]).count(), 0);
        assert_ne!(file_id(&data), file_id(&prepended));
    }

    fn directory(n: usize) -> BTreeMap<Vec<u8>, Digest> {
        (0..n)
            .map(|i| {
                (
                    format!("file-{i:06}").into_bytes(),
                    Digest::of(&i.to_be_bytes()),
                )
            })
            .collect()
    }

    #[test]
    fn sparse_diff_canonical_history_and_rollback() {
        let mut tree = Directory::default();
        let mut entries = directory(10_000);
        let a = tree.commit(&entries);
        let name = b"file-005000".to_vec();
        let value = file_id(b"edited");
        let old = entries.insert(name.clone(), value).unwrap();
        let b = tree.commit(&entries);
        let diff = tree.diff(a, b).unwrap();
        assert_eq!(
            diff.changes,
            [Change {
                name: name.clone(),
                before: Some(old),
                after: Some(value)
            }]
        );
        assert!(diff.expanded < 20);
        assert_eq!(tree.diff(a, a).unwrap().expanded, 0);
        assert_eq!(tree.get(a, &name), Some(old));
        let mut other = Directory::default();
        let mut order = BTreeMap::new();
        for (k, v) in entries.iter().rev() {
            order.insert(k.clone(), *v);
        }
        assert_eq!(other.commit(&order), b);
        order.remove(&name);
        other.commit(&order);
        order.insert(name.clone(), value);
        assert_eq!(other.commit(&order), b);
        let mut worst = 0;
        for _ in 0..8 {
            let t = Instant::now();
            for _ in 0..250 {
                for root in [a, b, b, a] {
                    assert!(black_box(&mut tree).rollback(black_box(root)));
                    assert_eq!(tree.head(), Some(root));
                }
            }
            worst = worst.max(t.elapsed().as_nanos() / 1000);
        }
        println!(
            "10k files, changed path expands {} nodes; worst batch mean {worst} ns/rollback",
            diff.expanded
        );
        assert!(worst <= 450_000);
        assert!(!tree.rollback(file_id(b"unknown")));
        assert_eq!(tree.head(), Some(a));
    }

    #[test]
    fn split_and_join_match_ordered_map_oracle() {
        let mut tree = Directory::default();
        let mut entries = BTreeMap::new();
        let mut prev = tree.commit(&entries);
        for n in [1, 97, 1500, 205, 0] {
            let mut next = directory(n);
            next.retain(|k, _| k.last() != Some(&b'3'));
            next.insert(vec![], Digest::of(&n.to_be_bytes()));
            next.insert(vec![0, 255], Digest::of(b"binary key"));
            let current = tree.commit(&next);
            let keys: std::collections::BTreeSet<_> = entries.keys().chain(next.keys()).collect();
            let expected: Vec<_> = keys
                .into_iter()
                .filter(|k| entries.get(*k) != next.get(*k))
                .map(|k| Change {
                    name: k.clone(),
                    before: entries.get(k).copied(),
                    after: next.get(k).copied(),
                })
                .collect();
            assert_eq!(tree.diff(prev, current).unwrap().changes, expected);
            entries = next;
            prev = current;
        }
    }
}
