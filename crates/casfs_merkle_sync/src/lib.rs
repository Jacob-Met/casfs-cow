//! A byte-framed pull protocol over a canonical, content-defined directory tree.
//! Independent peers need no shared commit history. Each receiver requests only
//! absent immutable objects and publishes the new root after verifying their closure.
use casfs_prolly::chunks;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, ErrorKind};

pub type Id = [u8; 32];
pub type Files = BTreeMap<Vec<u8>, Vec<u8>>;
const ENTRY: u8 = 1;
const BRANCH: u8 = 2;
const FILE: u8 = 3;
const CHUNK: u8 = 4;
const NAME: u8 = 5;
const DIRECTORY: u8 = 0;
const BATCH: usize = 48;
const OBJECT_LIMIT: usize = 1024 * 1024;
const CHUNK_LIMIT: usize = 32768;
fn bad(s: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, s)
}
fn hash(b: &[u8]) -> Id {
    Sha256::digest(b).into()
}
fn take<'a>(p: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (a, b) = p
        .split_at_checked(n)
        .ok_or_else(|| bad("truncated frame"))?;
    *p = b;
    Ok(a)
}
fn number(p: &mut &[u8]) -> io::Result<usize> {
    Ok(u32::from_le_bytes(take(p, 4)?.try_into().unwrap()) as usize)
}
fn ids(b: &[u8]) -> impl Iterator<Item = Id> + '_ {
    b.chunks_exact(32).map(|a| a.try_into().unwrap())
}

#[derive(Clone, Default)]
pub struct Store {
    objects: HashMap<Id, Vec<u8>>,
    prefixes: HashMap<[u8; 8], Option<Id>>,
    head: Option<Id>,
}
impl Store {
    pub fn head(&self) -> Option<Id> {
        self.head
    }
    fn remember(&mut self, id: Id, b: Vec<u8>) {
        let prefix = id[..8].try_into().unwrap();
        self.prefixes
            .entry(prefix)
            .and_modify(|old| {
                if *old != Some(id) {
                    *old = None;
                }
            })
            .or_insert(Some(id));
        self.objects.entry(id).or_insert(b);
    }
    fn put(&mut self, b: Vec<u8>) -> io::Result<Id> {
        if b.len() > OBJECT_LIMIT {
            return Err(bad("object too large"));
        }
        let id = hash(&b);
        self.remember(id, b);
        Ok(id)
    }

    /// Opaque path bytes are sorted lexicographically. A geometric key rank
    /// creates nested content-defined boundaries at successive tree levels.
    /// The hard fanout ceiling limits both local node size and transfer cost.
    pub fn commit(&mut self, files: &Files) -> io::Result<Id> {
        let mut level = Vec::with_capacity(files.len());
        for (name, data) in files {
            let mut manifest = vec![FILE];
            for chunk in chunks(data) {
                let mut b = vec![CHUNK];
                b.extend_from_slice(chunk);
                manifest.extend_from_slice(&self.put(b)?);
                if manifest.len() > OBJECT_LIMIT {
                    return Err(bad("file manifest too large"));
                }
            }
            let file = self.put(manifest)?;
            if name.len() > OBJECT_LIMIT - 33 {
                return Err(bad("path too long"));
            }
            let name_id = self.put_name(name)?;
            let mut e = vec![ENTRY];
            e.extend_from_slice(&file);
            e.extend_from_slice(&name_id);
            let rank = u64::from_le_bytes(hash(name)[..8].try_into().unwrap()).trailing_zeros();
            level.push((self.put(e)?, rank));
        }
        if level.is_empty() {
            level.push((self.put(vec![BRANCH])?, 0));
        }
        let mut height = 1;
        while level.len() > 1 {
            let mut next = Vec::new();
            let mut group = Vec::new();
            for item in level {
                group.push(item);
                if item.1 >= height || group.len() == 8 {
                    next.push(self.group(&mut group)?);
                }
            }
            if !group.is_empty() {
                next.push(self.group(&mut group)?);
            }
            level = next;
            height += 1;
        }
        self.head = Some(level[0].0);
        Ok(level[0].0)
    }
    fn put_name(&mut self, name: &[u8]) -> io::Result<Id> {
        // Prefix nodes let revisions and renames reuse long common path bytes.
        let mut parent: Option<Id> = None;
        for part in name.chunks(256) {
            let mut b = vec![NAME, u8::from(parent.is_some())];
            if let Some(id) = parent {
                b.extend_from_slice(&id);
            }
            b.extend_from_slice(part);
            parent = Some(self.put(b)?);
        }
        match parent {
            Some(id) => Ok(id),
            None => self.put(vec![NAME, 0]),
        }
    }
    fn name(&self, mut id: Id) -> io::Result<Vec<u8>> {
        let mut parts = Vec::new();
        let mut size: usize = 0;
        loop {
            let b = &self.objects[&id];
            let start = if b[1] == 1 { 34 } else { 2 };
            let bytes = &b[start..];
            size = size
                .checked_add(bytes.len())
                .ok_or_else(|| bad("path size overflow"))?;
            if size > OBJECT_LIMIT {
                return Err(bad("path size exceeded"));
            }
            parts.push(bytes);
            if b[1] == 0 {
                break;
            }
            id = b[2..34].try_into().unwrap();
        }
        let mut out = Vec::with_capacity(size);
        for part in parts.into_iter().rev() {
            out.extend_from_slice(part);
        }
        Ok(out)
    }
    fn group(&mut self, group: &mut Vec<(Id, u32)>) -> io::Result<(Id, u32)> {
        let last = *group.last().unwrap();
        let id = if group.len() == 1 {
            last.0
        } else {
            let mut b = vec![BRANCH];
            for (id, _) in group.iter() {
                b.extend_from_slice(id);
            }
            self.put(b)?
        };
        group.clear();
        Ok((id, last.1))
    }

    pub fn files(&self) -> io::Result<Files> {
        let mut files = Files::new();
        let mut stack = vec![self.head.ok_or_else(|| bad("no root"))?];
        let mut seen = HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                return Err(bad("duplicate directory subtree"));
            }
            let b = self
                .objects
                .get(&id)
                .ok_or_else(|| bad("missing directory object"))?;
            match b[0] {
                BRANCH => stack.extend(ids(&b[1..])),
                ENTRY => {
                    let file: Id = b[1..33].try_into().unwrap();
                    let mut out = Vec::new();
                    for key in ids(&self.objects[&file][1..]) {
                        out.extend_from_slice(&self.objects[&key][1..]);
                    }
                    if files
                        .insert(self.name(b[33..65].try_into().unwrap())?, out)
                        .is_some()
                    {
                        return Err(bad("duplicate path"));
                    }
                }
                _ => return Err(bad("expected directory")),
            }
        }
        Ok(files)
    }
}

/// Transport implementations exchange binary messages, without exposing their
/// backing stores to the receiver. Byte zero requests the current root. A byte
/// one requests full SHA-256 IDs; byte two requests eight-byte lookup hints.
/// Ambiguous hints trigger a full-ID retry. All received objects are verified
/// using the complete expected SHA-256 digest in both modes.
pub trait Transport {
    fn exchange(&mut self, request: &[u8]) -> io::Result<Vec<u8>>;
}
impl Transport for &Store {
    fn exchange(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        if request == [0] {
            return self
                .head
                .map(|x| x.to_vec())
                .ok_or_else(|| bad("no source root"));
        }
        let width = match request.first() {
            Some(1) => 32,
            Some(2) => 8,
            _ => return Err(bad("invalid request type")),
        };
        if request.len() == 1
            || (request.len() - 1) % width != 0
            || (request.len() - 1) / width > BATCH
        {
            return Err(bad("invalid object request"));
        }
        let mut out = Vec::new();
        for key in request[1..].chunks_exact(width) {
            let id: Id = if width == 32 {
                key.try_into().unwrap()
            } else {
                let prefix: &[u8; 8] = key.try_into().unwrap();
                match self.prefixes.get(prefix) {
                    Some(Some(id)) => *id,
                    Some(None) => {
                        out.extend_from_slice(&u32::MAX.to_le_bytes());
                        continue;
                    }
                    None => return Err(bad("unknown object hint")),
                }
            };
            let b = self
                .objects
                .get(&id)
                .ok_or_else(|| bad("requested object missing"))?;
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        Ok(out)
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_rounds: usize,
    pub metadata_bytes: usize,
    pub chunk_bytes: usize,
}
#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub rounds: usize,
    pub metadata_bytes: usize,
    pub chunk_bytes: usize,
    pub nodes: usize,
    pub chunks: usize,
}
fn tx<T: Transport>(
    transport: &mut T,
    b: &[u8],
    limits: Limits,
    stats: &mut Stats,
) -> io::Result<Vec<u8>> {
    stats.rounds += 1;
    stats.metadata_bytes = stats
        .metadata_bytes
        .checked_add(b.len())
        .ok_or_else(|| bad("byte overflow"))?;
    if stats.rounds > limits.max_rounds || stats.metadata_bytes > limits.metadata_bytes {
        return Err(bad("request budget exceeded"));
    }
    transport.exchange(b)
}
fn correct_kind(tag: u8, want: u8) -> bool {
    tag == want || want == DIRECTORY && matches!(tag, ENTRY | BRANCH)
}
fn children(b: &[u8], kind: u8) -> io::Result<Vec<(Id, u8)>> {
    let (&tag, body) = b.split_first().ok_or_else(|| bad("empty object"))?;
    if !correct_kind(tag, kind) {
        return Err(bad("wrong object type"));
    }
    match tag {
        BRANCH if body.len() % 32 == 0 && body.len() <= 8 * 32 => {
            Ok(ids(body).map(|id| (id, DIRECTORY)).collect())
        }
        ENTRY if body.len() == 64 => Ok(vec![
            (body[..32].try_into().unwrap(), FILE),
            (body[32..].try_into().unwrap(), NAME),
        ]),
        NAME if body.first() == Some(&0) && body.len() <= 257 => Ok(Vec::new()),
        NAME if body.first() == Some(&1) && (34..=289).contains(&body.len()) => {
            Ok(vec![(body[1..33].try_into().unwrap(), NAME)])
        }
        FILE if body.len() % 32 == 0 => Ok(ids(body).map(|id| (id, CHUNK)).collect()),
        CHUNK if body.len() <= CHUNK_LIMIT => Ok(Vec::new()),
        _ => Err(bad("invalid object")),
    }
}

impl Store {
    /// Pull a trusted advertised root. Metadata accounting includes both
    /// directions and all framing. Only actual chunk contents count as payload.
    pub fn pull<T: Transport>(
        &mut self,
        transport: &mut T,
        expected: Id,
        limits: Limits,
    ) -> io::Result<Stats> {
        let mut stats = Stats::default();
        let root = tx(transport, &[0], limits, &mut stats)?;
        if root.as_slice() != expected {
            return Err(bad("advertised root mismatch"));
        }
        stats.metadata_bytes += root.len();
        if stats.metadata_bytes > limits.metadata_bytes {
            return Err(bad("root budget exceeded"));
        }
        let mut frontier = BTreeSet::from([(expected, DIRECTORY)]);
        let mut staged: HashMap<Id, Vec<u8>> = HashMap::new();
        while !frontier.is_empty() {
            let mut missing = Vec::new();
            for (id, kind) in std::mem::take(&mut frontier) {
                if let Some(local) = self.objects.get(&id).or_else(|| staged.get(&id)) {
                    if !correct_kind(local[0], kind) {
                        return Err(bad("invalid local link type"));
                    }
                } else {
                    missing.push((id, kind));
                }
            }
            for batch in missing.chunks(BATCH) {
                let mut waiting = batch.to_vec();
                for (mode, width) in [(2, 8), (1, 32)] {
                    if waiting.is_empty() {
                        break;
                    }
                    let mut req = vec![mode];
                    for (id, _) in &waiting {
                        req.extend_from_slice(&id[..width]);
                    }
                    let packet = tx(transport, &req, limits, &mut stats)?;
                    let mut p = packet.as_slice();
                    let mut retry = Vec::new();
                    for (id, kind) in &waiting {
                        let n = number(&mut p)?;
                        if n == u32::MAX as usize && mode == 2 {
                            stats.metadata_bytes += 4;
                            if stats.metadata_bytes > limits.metadata_bytes {
                                return Err(bad("hint retry budget exceeded"));
                            }
                            retry.push((*id, *kind));
                            continue;
                        }
                        if n > OBJECT_LIMIT {
                            return Err(bad("oversize response object"));
                        }
                        let b = take(&mut p, n)?;
                        if hash(b) != *id {
                            return Err(bad("object digest mismatch"));
                        }
                        let links = children(b, *kind)?;
                        let payload = if *kind == CHUNK { n - 1 } else { 0 };
                        stats.metadata_bytes = stats
                            .metadata_bytes
                            .checked_add(4 + n - payload)
                            .ok_or_else(|| bad("ledger overflow"))?;
                        stats.chunk_bytes = stats
                            .chunk_bytes
                            .checked_add(payload)
                            .ok_or_else(|| bad("ledger overflow"))?;
                        if stats.metadata_bytes > limits.metadata_bytes
                            || stats.chunk_bytes > limits.chunk_bytes
                        {
                            return Err(bad("response budget exceeded"));
                        }
                        if *kind == CHUNK {
                            stats.chunks += 1;
                        } else {
                            stats.nodes += 1;
                        }
                        frontier.extend(links);
                        staged.insert(*id, b.to_vec());
                    }
                    if !p.is_empty() {
                        return Err(bad("response has trailing bytes"));
                    }
                    waiting = retry;
                }
            }
        }
        for (id, bytes) in staged {
            self.remember(id, bytes);
        }
        self.head = Some(expected);
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Meter<'a> {
        source: &'a Store,
        wire: usize,
        requested: BTreeSet<Id>,
    }
    impl Transport for Meter<'_> {
        fn exchange(&mut self, b: &[u8]) -> io::Result<Vec<u8>> {
            let response = (&*self.source).exchange(b)?;
            if b[0] != 0 {
                let mut p = response.as_slice();
                while !p.is_empty() {
                    let n = number(&mut p)?;
                    if n == u32::MAX as usize {
                        continue;
                    }
                    let bytes = take(&mut p, n)?;
                    assert!(
                        self.requested.insert(hash(bytes)),
                        "duplicate object response"
                    );
                }
            }
            self.wire += b.len() + response.len();
            Ok(response)
        }
    }
    fn unlimited() -> Limits {
        Limits {
            max_rounds: 20000,
            metadata_bytes: 512 << 20,
            chunk_bytes: 512 << 20,
        }
    }
    fn name(i: usize) -> Vec<u8> {
        let mut k = b"shared/".repeat(12);
        k.extend_from_slice(
            format!("identical-component-{:05}/file-{:05}.rs", i / 1000, i).as_bytes(),
        );
        k
    }
    fn make_files() -> Files {
        (0..50_000)
            .map(|i| {
                let mut v = b"pub const SEED: u64 = ".to_vec();
                v.extend_from_slice(format!("{i};\n").as_bytes());
                (name(i), v)
            })
            .collect()
    }
    #[test]
    fn sparse_wire_against_full_copy() {
        let mut files = make_files();
        let mut receiver = Store::default();
        let original = receiver.commit(&files).unwrap();
        let before_chunks: HashSet<Id> = receiver
            .objects
            .iter()
            .filter(|(_, b)| b[0] == CHUNK)
            .map(|(k, _)| *k)
            .collect();
        files.insert(name(301), b"let revised = true;".to_vec());
        files.insert(name(22001), b"let revised = true;".to_vec());
        files.remove(&name(11000));
        let old = files.remove(&name(42000)).unwrap();
        let mut renamed = name(30019);
        renamed.extend_from_slice(b".renamed");
        files.insert(renamed, old);
        let mut source = Store::default();
        let target = source.commit(&files).unwrap();
        assert_ne!(target, original);
        let expected: HashSet<Id> = source
            .objects
            .iter()
            .filter(|(id, b)| b[0] == CHUNK && !before_chunks.contains(*id))
            .map(|(k, _)| *k)
            .collect();
        let mut meter = Meter {
            source: &source,
            wire: 0,
            requested: BTreeSet::new(),
        };
        let delta = receiver
            .pull(
                &mut meter,
                target,
                Limits {
                    max_rounds: 64,
                    metadata_bytes: 8192,
                    chunk_bytes: 1 << 20,
                },
            )
            .unwrap();
        assert_eq!(meter.wire, delta.metadata_bytes + delta.chunk_bytes);
        let actual: HashSet<_> = meter
            .requested
            .iter()
            .copied()
            .filter(|id| source.objects[id][0] == CHUNK)
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 1);
        assert_eq!(receiver.files().unwrap(), files);
        let again = receiver.pull(&mut meter, target, unlimited()).unwrap();
        assert_eq!(
            (again.rounds, again.metadata_bytes, again.chunks),
            (1, 33, 0)
        );
        let mut empty = Store::default();
        let mut baseline = Meter {
            source: &source,
            wire: 0,
            requested: BTreeSet::new(),
        };
        let full = empty.pull(&mut baseline, target, unlimited()).unwrap();
        assert_eq!(baseline.wire, full.metadata_bytes + full.chunk_bytes);
        assert_eq!(empty.files().unwrap(), files);
        println!("5 changed paths / 50k, rename/delete/shared prefix: sparse {delta:?}, full {full:?}, exact bytes {}",delta.chunk_bytes);
    }

    #[test]
    fn independent_five_edits() {
        let base = make_files();
        let mut local = Store::default();
        local.commit(&base).unwrap();
        let mut rng = 0x8d9dc1911076u64;
        let mut worst = 0;
        for trial in 0..8 {
            let mut files = base.clone();
            let mut edits = std::collections::BTreeSet::new();
            while edits.len() < 5 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                edits.insert((rng % 50000) as usize);
            }
            for n in edits {
                files.insert(name(n), format!("updated-{}-{}", trial, n).into_bytes());
            }
            let mut src = Store::default();
            let target = src.commit(&files).unwrap();
            let mut dst = local.clone();
            let s = dst.pull(&mut &src, target, unlimited()).unwrap();
            assert_eq!(dst.files().unwrap(), files);
            worst = worst.max(s.metadata_bytes);
            println!(
                "five edits case {trial}: {} B {} nodes",
                s.metadata_bytes, s.nodes
            );
        }
        assert!(worst <= 8192, "worst independent case: {worst}");
    }

    #[test]
    fn ambiguous_hints_retry_full_sha_and_verify_long_names() {
        let mut src = Store::default();
        let prefix = b"indistinguishable-prefix/".repeat(156);
        let a = [&prefix[..], b"a"].concat();
        let b = [&prefix[..], b"b"].concat();
        let c = [&prefix[..], b"c"].concat();
        let mut files = Files::from([(a.clone(), vec![99]), (b.clone(), vec![33])]);
        let mut dst = Store::default();
        dst.commit(&files).unwrap();
        let old = files.remove(&a).unwrap();
        files.insert(c, old);
        let target = src.commit(&files).unwrap();
        // Simulate the server's ambiguous-prefix marker to exercise the 256-bit retry.
        src.prefixes.insert(target[..8].try_into().unwrap(), None);
        let mut meter = Meter {
            source: &src,
            wire: 0,
            requested: BTreeSet::new(),
        };
        let s = dst
            .pull(
                &mut meter,
                target,
                Limits {
                    max_rounds: 64,
                    metadata_bytes: 8192,
                    chunk_bytes: 0,
                },
            )
            .unwrap();
        assert_eq!(s.chunk_bytes, 0);
        assert_eq!(meter.wire, s.metadata_bytes);
        assert_eq!(dst.files().unwrap(), files);
    }

    #[test]
    fn empty_binary_paths_multichunk_and_rollback() {
        let mut data = vec![0; 350_000];
        let mut seed = 91u64;
        for v in &mut data {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *v = seed as u8;
        }
        let mut files = Files::from([(vec![0, 239, 255], data.clone()), (vec![], vec![])]);
        let mut local = Store::default();
        let old = local.commit(&files).unwrap();
        data[120_000] ^= 218;
        files.insert(vec![0, 239, 255], data);
        let mut src = Store::default();
        let new = src.commit(&files).unwrap();
        let before = local.objects.len();
        let denied = Limits {
            max_rounds: 2,
            ..unlimited()
        };
        assert!(local.pull(&mut &src, new, denied).is_err());
        assert_eq!(local.head(), Some(old));
        assert_eq!(local.objects.len(), before);
        struct Corrupt<'a>(&'a Store);
        impl Transport for Corrupt<'_> {
            fn exchange(&mut self, b: &[u8]) -> io::Result<Vec<u8>> {
                let mut out = (&*self.0).exchange(b)?;
                if b[0] != 0 {
                    *out.last_mut().unwrap() ^= 1;
                }
                Ok(out)
            }
        }
        assert!(local.pull(&mut Corrupt(&src), new, unlimited()).is_err());
        assert_eq!(local.head(), Some(old));
        assert_eq!(local.objects.len(), before);
        let stats = local.pull(&mut &src, new, unlimited()).unwrap();
        assert!(stats.chunks > 0 && stats.chunk_bytes < 65536);
        assert_eq!(local.files().unwrap(), files);
        let empty = src.commit(&Files::new()).unwrap();
        assert_eq!(
            local
                .pull(&mut &src, empty, unlimited())
                .unwrap()
                .chunk_bytes,
            0
        );
        assert!(local.files().unwrap().is_empty());
    }
}
