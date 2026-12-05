//! Byte-oriented relative lookup in an immutable, in-memory CASFS snapshot.
//! Directory handles pin their snapshot. Absolute requests and absolute symlink
//! targets are rejected. Following a parent from the snapshot root is an error.
//! The bounded direct-mapped cache is a hint; a miss, busy slot or long key
//! always uses the same checked component walker.
pub use casfs_core::ObjectId;
use std::collections::{hash_map::RandomState, BTreeMap};
use std::hash::{BuildHasher, Hasher};
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
    Arc,
};

const PATH_MAX: usize = 4096;
const NAME_MAX: usize = 255;
const SYMLINK_LIMIT: usize = 40;
const KEY_WORDS: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotFound,
    NotDirectory,
    Escape,
    Loop,
    InvalidPath,
    NameTooLong,
    Exists,
}
impl Error {
    /// Linux errno. EXDEV is used for a violation of the snapshot boundary.
    pub fn errno(self) -> i32 {
        match self {
            Self::NotFound => 2,
            Self::NotDirectory => 20,
            Self::Escape => 18,
            Self::Loop => 40,
            Self::InvalidPath => 22,
            Self::NameTooLong => 36,
            Self::Exists => 17,
        }
    }
}

enum Kind {
    Directory(BTreeMap<Vec<u8>, usize>),
    File(ObjectId),
    Link(Vec<u8>),
}
struct Node {
    parent: usize,
    kind: Kind,
}
fn checked_path(p: &[u8]) -> Result<(), Error> {
    if p.is_empty() {
        return Err(Error::NotFound);
    }
    if p.len() > PATH_MAX {
        return Err(Error::NameTooLong);
    }
    if p.contains(&0) {
        return Err(Error::InvalidPath);
    }
    if p[0] == b'/' {
        return Err(Error::Escape);
    }
    Ok(())
}

pub struct Builder {
    nodes: Vec<Node>,
}
impl Default for Builder {
    fn default() -> Self {
        Self {
            nodes: vec![Node {
                parent: 0,
                kind: Kind::Directory(BTreeMap::new()),
            }],
        }
    }
}
impl Builder {
    pub fn directory(&mut self, path: &[u8]) -> Result<(), Error> {
        self.insert(path, Kind::Directory(BTreeMap::new()))
    }
    pub fn file(&mut self, path: &[u8], id: ObjectId) -> Result<(), Error> {
        self.insert(path, Kind::File(id))
    }
    pub fn symlink(&mut self, path: &[u8], target: &[u8]) -> Result<(), Error> {
        if target.contains(&0) {
            return Err(Error::InvalidPath);
        }
        if target.len() > PATH_MAX {
            return Err(Error::NameTooLong);
        }
        self.insert(path, Kind::Link(target.to_vec()))
    }
    // Construction consumes canonical archive names; it never follows links.
    fn insert(&mut self, path: &[u8], kind: Kind) -> Result<(), Error> {
        checked_path(path)?;
        let mut parent = 0;
        let mut parts = path.split(|&c| c == b'/').peekable();
        while let Some(name) = parts.next() {
            if name.is_empty() || name == b"." || name == b".." {
                return Err(Error::InvalidPath);
            }
            if name.len() > NAME_MAX {
                return Err(Error::NameTooLong);
            }
            let id = self.nodes.len();
            let Kind::Directory(children) = &mut self.nodes[parent].kind else {
                return Err(Error::NotDirectory);
            };
            if parts.peek().is_some() {
                parent = *children.get(name).ok_or(Error::NotFound)?;
            } else {
                if children.contains_key(name) {
                    return Err(Error::Exists);
                }
                children.insert(name.to_vec(), id);
                self.nodes.push(Node { parent, kind });
                return Ok(());
            }
        }
        Err(Error::InvalidPath)
    }
    /// Zero slots disables caching. All handles created from this root share
    /// its private cache and immutable node arena.
    pub fn finish(self, slots: usize) -> Handle {
        Handle {
            tree: Arc::new(Tree {
                nodes: self.nodes,
                cache: (0..slots).map(|_| Slot::new()).collect(),
                hasher: RandomState::new(),
            }),
            id: 0,
        }
    }
}

// All payload words are atomic, including key bytes. A reader accepts only
// matching even sequence numbers around an exact key+value read. Writers use
// one CAS; contention bypasses insertion. Avoid wraparound by retiring a slot
// permanently when its sequence cannot advance again.
struct Slot {
    sequence: AtomicU64,
    start: AtomicUsize,
    len: AtomicUsize,
    id: AtomicUsize,
    key: [AtomicU64; KEY_WORDS],
}
fn word(b: &[u8]) -> u64 {
    let mut padded = [0; 8];
    padded[..b.len()].copy_from_slice(b);
    u64::from_le_bytes(padded)
}
impl Slot {
    fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            start: AtomicUsize::new(0),
            len: AtomicUsize::new(0),
            id: AtomicUsize::new(0),
            key: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
    fn get(&self, start: usize, p: &[u8]) -> Option<usize> {
        let seq = self.sequence.load(SeqCst);
        if seq == 0
            || seq & 1 != 0
            || self.len.load(SeqCst) != p.len()
            || self.start.load(SeqCst) != start
        {
            return None;
        }
        for (w, bytes) in self.key.iter().zip(p.chunks(8)) {
            if w.load(SeqCst) != word(bytes) {
                return None;
            }
        }
        let id = self.id.load(SeqCst);
        (seq == self.sequence.load(SeqCst)).then_some(id)
    }
    fn put(&self, start: usize, p: &[u8], id: usize) {
        let seq = self.sequence.load(SeqCst);
        if seq & 1 != 0
            || seq > u64::MAX - 2
            || self
                .sequence
                .compare_exchange(seq, seq + 1, SeqCst, SeqCst)
                .is_err()
        {
            return;
        }
        self.start.store(start, SeqCst);
        self.len.store(p.len(), SeqCst);
        for (w, bytes) in self.key.iter().zip(p.chunks(8)) {
            w.store(word(bytes), SeqCst);
        }
        self.id.store(id, SeqCst);
        self.sequence.store(seq + 2, SeqCst);
    }
}

struct Tree {
    nodes: Vec<Node>,
    cache: Vec<Slot>,
    hasher: RandomState,
}
impl Tree {
    fn slot(&self, start: usize, p: &[u8]) -> Option<&Slot> {
        if p.is_empty() || p.len() > KEY_WORDS * 8 || self.cache.is_empty() {
            return None;
        }
        let mut h = self.hasher.build_hasher();
        h.write_usize(start);
        h.write(p);
        Some(&self.cache[h.finish() as usize % self.cache.len()])
    }
    fn resolve(&self, start: usize, p: &[u8]) -> Result<usize, Error> {
        let slot = self.slot(start, p);
        if let Some(id) = slot.and_then(|s| s.get(start, p)) {
            return Ok(id);
        }
        let result = self.walk(start, p)?;
        if let Some(s) = slot {
            s.put(start, p, result);
        }
        Ok(result)
    }

    fn walk<'a>(&'a self, start: usize, p: &'a [u8]) -> Result<usize, Error> {
        checked_path(p)?;
        let mut current = start;
        let mut followed = 0;
        // Each pending suffix borrows either the caller's bytes or this pinned
        // arena. The stack grows by at most one suffix per symlink expansion.
        let mut pending = vec![p];
        while let Some(part) = pending.pop() {
            let Kind::Directory(children) = &self.nodes[current].kind else {
                return Err(Error::NotDirectory);
            };
            let first = part.iter().position(|&b| b != b'/').unwrap_or(part.len());
            let part = &part[first..];
            if part.is_empty() {
                continue;
            }
            let end = part.iter().position(|&b| b == b'/').unwrap_or(part.len());
            let name = &part[..end];
            if name.len() > NAME_MAX {
                return Err(Error::NameTooLong);
            }
            if end < part.len() {
                pending.push(&part[end..]);
            }
            match name {
                b"." => continue,
                b".." => {
                    if current == 0 {
                        return Err(Error::Escape);
                    }
                    current = self.nodes[current].parent;
                }
                _ => {
                    let id = *children.get(name).ok_or(Error::NotFound)?;
                    match &self.nodes[id].kind {
                        Kind::Link(target) => {
                            if followed == SYMLINK_LIMIT {
                                return Err(Error::Loop);
                            }
                            followed += 1;
                            checked_path(target)?;
                            pending.push(target);
                        }
                        _ => current = id,
                    }
                }
            }
        }
        Ok(current)
    }
}

#[derive(Clone)]
pub struct Handle {
    tree: Arc<Tree>,
    id: usize,
}
impl Handle {
    pub fn resolve(&self, path: &[u8]) -> Result<Self, Error> {
        let id = self.tree.resolve(self.id, path)?;
        Ok(Self {
            tree: Arc::clone(&self.tree),
            id,
        })
    }
    pub fn file_id(&self) -> Option<ObjectId> {
        match self.tree.nodes[self.id].kind {
            Kind::File(id) => Some(id),
            _ => None,
        }
    }
    pub fn is_directory(&self) -> bool {
        matches!(self.tree.nodes[self.id].kind, Kind::Directory(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{hint::black_box, sync::Barrier, thread, time::Instant};
    fn fixture(slots: usize, epoch: u8) -> Handle {
        let mut b = Builder::default();
        for dir in [b"a".as_slice(), b"b", b"a/deep"] {
            b.directory(dir).unwrap();
        }
        b.file(b"a/data", ObjectId::of(&[epoch, 1])).unwrap();
        b.file(b"b/data", ObjectId::of(&[epoch, 2])).unwrap();
        b.file(b"a/\xff", ObjectId::of(b"binary")).unwrap();
        b.symlink(b"a/deep/up", b"..").unwrap();
        b.symlink(b"alias", b"a/deep").unwrap();
        b.symlink(b"a/relative", b"../b").unwrap();
        b.symlink(b"a/cycle", b"cycle").unwrap();
        b.symlink(b"a/outside", b"../..").unwrap();
        b.symlink(b"a/absolute", b"/x").unwrap();
        b.symlink(b"a/empty", b"").unwrap();
        b.finish(slots)
    }
    fn err(h: &Handle, p: &[u8]) -> Error {
        h.resolve(p).err().expect("expected lookup failure")
    }

    #[test]
    fn relative_semantics_preserve_confinement() {
        let h = fixture(1, 0);
        let a = h.resolve(b"a").unwrap();
        assert_eq!(
            a.resolve(b"./deep//up/data").unwrap().file_id(),
            Some(ObjectId::of(&[0, 1]))
        );
        assert_eq!(
            h.resolve(b"alias/../relative/data").unwrap().file_id(),
            Some(ObjectId::of(&[0, 2]))
        );
        assert_eq!(
            h.resolve(b"a/\xff").unwrap().file_id(),
            Some(ObjectId::of(b"binary"))
        );
        assert!(h.resolve(b"a////").unwrap().is_directory());
        for path in [
            b"..".as_slice(),
            b"/a",
            b"a/../..",
            b"a/outside",
            b"a/absolute",
        ] {
            assert_eq!(err(&h, path), Error::Escape);
        }
        for path in [
            b"a/data/".as_slice(),
            b"a/data/.",
            b"a/data/..",
            b"a/data/xxx",
        ] {
            assert_eq!(err(&h, path), Error::NotDirectory);
        }
        assert_eq!(err(&h, b"a/cycle").errno(), 40);
        assert_eq!(err(&h, b"a/empty"), Error::NotFound);
        assert_eq!(err(&h, b""), Error::NotFound);
        assert_eq!(err(&h, b"a/\0"), Error::InvalidPath);
        assert_eq!(err(&h, &[b'x'; 256]), Error::NameTooLong);
        let mut long = b"a/".to_vec();
        for _ in 0..100 {
            long.extend_from_slice(b"./");
        }
        long.extend_from_slice(b"data");
        assert_eq!(
            h.resolve(&long).unwrap().file_id(),
            Some(ObjectId::of(&[0, 1]))
        );
    }

    #[test]
    fn exact_symlink_budget_and_sequence_saturation() {
        let mut b = Builder::default();
        b.file(b"end", ObjectId::of(b"ok")).unwrap();
        for n in 0..41 {
            let dst = if n == 40 {
                "end".to_string()
            } else {
                format!("l{}", n + 1)
            };
            b.symlink(format!("l{n}").as_bytes(), dst.as_bytes())
                .unwrap();
        }
        let h = b.finish(1);
        assert!(h.resolve(b"l1").unwrap().file_id().is_some());
        assert_eq!(err(&h, b"l0"), Error::Loop);
        let slot = Slot::new();
        slot.put(1, b"short", 9);
        slot.sequence.store(u64::MAX - 1, SeqCst);
        slot.put(2, b"short", 31);
        assert_eq!(slot.get(1, b"short"), Some(9));
        assert_eq!(slot.get(2, b"short"), None);
    }

    #[test]
    fn contended_collisions_and_snapshot_lifetimes() {
        let root = fixture(1, 7);
        let old = Arc::downgrade(&root.tree);
        let dirs = [root.resolve(b"a").unwrap(), root.resolve(b"b").unwrap()];
        let pinned = dirs[0].resolve(b"data").unwrap();
        drop(root);
        let replacement = fixture(1, 8);
        let expected = [ObjectId::of(&[7, 1]), ObjectId::of(&[7, 2])];
        let gate = Arc::new(Barrier::new(8));
        thread::scope(|scope| {
            for worker in 0..8 {
                let dirs = &dirs;
                let gate = Arc::clone(&gate);
                scope.spawn(move || {
                    gate.wait();
                    for tick in 0..10000 {
                        let i = (tick + worker) % 2;
                        let p = if (tick / 2) % 2 == 0 {
                            b"data".as_slice()
                        } else {
                            b"./data"
                        };
                        assert_eq!(dirs[i].resolve(p).unwrap().file_id(), Some(expected[i]));
                        if tick % 31 == 0 {
                            assert_eq!(err(&dirs[i], b"data/.."), Error::NotDirectory);
                        }
                    }
                });
            }
        });
        assert_eq!(
            replacement.resolve(b"a/data").unwrap().file_id(),
            Some(ObjectId::of(&[8, 1]))
        );
        assert_eq!(pinned.file_id(), Some(expected[0]));
        drop(dirs);
        assert!(old.upgrade().is_some());
        drop(pinned);
        assert!(old.upgrade().is_none());
    }

    #[test]
    fn matched_hot_and_uncached_cost() {
        let cached = fixture(64, 11);
        let direct = fixture(0, 11);
        let p = b"alias/up/relative/data";
        let expected = Some(ObjectId::of(&[11, 2]));
        assert_eq!(cached.resolve(p).unwrap().file_id(), expected);
        assert!(cached.tree.slot(0, p).unwrap().get(0, p).is_some());
        let mut times: [Vec<u128>; 2] = [vec![], vec![]];
        for _ in 0..2500 {
            for i in [0, 1, 1, 0] {
                let root = if i == 0 { &direct } else { &cached };
                let start = Instant::now();
                let file = black_box(root).resolve(black_box(p)).unwrap();
                let elapsed = start.elapsed().as_nanos();
                assert_eq!(file.file_id(), expected);
                times[i].push(elapsed);
            }
        }
        for (label, samples) in ["uncached", "hit"].iter().zip(&mut times) {
            samples.sort_unstable();
            println!(
                "{label}: 5000 per-lookup ns, p50={} p99={} max={}",
                samples[2499], samples[4949], samples[4999]
            );
        }
        assert!(times[1][4949] < 350, "cache-hit p99 exceeded 350 ns");
    }
}
