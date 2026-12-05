//! Crash-safe packfile compaction for a private Linux directory.
//! A snapshot leases one immutable root. Open pack descriptors keep its extents
//! readable after reclamation. CURRENT is the single durable commit point.
pub use casfs_core::ObjectId;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}
fn pack_name(id: u64) -> String {
    format!("pack-{id:016x}")
}
fn pack_id(name: &str) -> Option<u64> {
    let id = u64::from_str_radix(name.strip_prefix("pack-")?, 16).ok()?;
    (pack_name(id) == name).then_some(id)
}

#[derive(Clone)]
struct Extent {
    pack: u64,
    file: Arc<File>,
    start: u64,
    len: u64,
}
type Index = BTreeMap<ObjectId, Extent>;

#[derive(Clone, Default)]
pub struct Snapshot {
    epoch: u64,
    index: Arc<Index>,
}
impl Snapshot {
    /// Read the verified published generation without acquiring the directory's
    /// write lock or cleaning draft packs. The caller must exclude epoch mutation
    /// until the returned snapshot's objects have been read.
    pub fn read_current(dir: &Path) -> io::Result<Self> {
        load_manifest(dir, &fs::read_to_string(dir.join("CURRENT"))?)
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn ids(&self) -> impl Iterator<Item = ObjectId> + '_ {
        self.index.keys().copied()
    }
    pub fn get(&self, id: ObjectId) -> io::Result<Vec<u8>> {
        let entry = self
            .index
            .get(&id)
            .ok_or_else(|| io::Error::from(ErrorKind::NotFound))?;
        let size = usize::try_from(entry.len).map_err(|_| invalid("object too large"))?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(io::Error::other)?;
        bytes.resize(size, 0);
        entry.file.read_exact_at(&mut bytes, entry.start)?;
        if ObjectId::try_of(&bytes)? != id {
            return Err(invalid("pack content digest mismatch"));
        }
        Ok(bytes)
    }
}

struct Draft {
    path: PathBuf,
    file: Arc<File>,
    id: u64,
    bytes: u64,
    entries: Index,
}
impl Drop for Draft {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
impl Draft {
    fn add(&mut self, bytes: &[u8]) -> io::Result<ObjectId> {
        let id = ObjectId::try_of(bytes)?;
        if !self.entries.contains_key(&id) {
            let len = bytes.len() as u64;
            let end = self
                .bytes
                .checked_add(len)
                .ok_or_else(|| invalid("pack size overflow"))?;
            self.file.write_all_at(bytes, self.bytes)?;
            self.entries.insert(
                id,
                Extent {
                    pack: self.id,
                    file: self.file.clone(),
                    start: self.bytes,
                    len,
                },
            );
            self.bytes = end;
        }
        Ok(id)
    }
}

/// One writer instance per directory. Share it through Arc between threads.
/// Snapshot creation and reads do not acquire the writer or compaction mutex.
pub struct Store {
    dir: PathBuf,
    directory: File,
    head: RwLock<Snapshot>,
    writer: Mutex<()>,
    collector: Mutex<()>,
    next: AtomicU64,
}
impl Store {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let dir = path.as_ref().canonicalize()?;
        let directory = File::open(&dir)?;
        directory.try_lock()?;
        let head = match fs::read_to_string(dir.join("CURRENT")) {
            Ok(text) => load_manifest(&dir, &text)?,
            Err(e) if e.kind() == ErrorKind::NotFound => Snapshot::default(),
            Err(e) => return Err(e),
        };
        let live: BTreeSet<_> = head.index.values().map(|x| x.pack).collect();
        let mut largest = 0;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(id) = pack_id(&name) {
                largest = largest.max(id);
                if !live.contains(&id) {
                    fs::remove_file(entry.path())?;
                }
            } else if name == "CURRENT.new"
                || name
                    .strip_prefix(".draft-")
                    .and_then(|s| s.parse::<u64>().ok())
                    .is_some()
            {
                fs::remove_file(entry.path())?;
            }
        }
        directory.sync_all()?;
        Ok(Self {
            dir,
            directory,
            head: RwLock::new(head),
            writer: Mutex::new(()),
            collector: Mutex::new(()),
            next: AtomicU64::new(largest),
        })
    }
    pub fn snapshot(&self) -> Snapshot {
        self.head.read().unwrap().clone()
    }
    fn draft(&self) -> io::Result<Draft> {
        let id = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |x| x.checked_add(1))
            .map_err(|_| invalid("pack IDs exhausted"))?
            + 1;
        let path = self.dir.join(format!(".draft-{id}"));
        let file = Arc::new(
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)?,
        );
        Ok(Draft {
            path,
            file,
            id,
            bytes: 0,
            entries: Index::new(),
        })
    }
    /// Apply removals then additions to the latest root. Concurrent commits
    /// merge at publication and never replace a root captured before staging.
    pub fn commit(&self, remove: &[ObjectId], add: &[&[u8]]) -> io::Result<Snapshot> {
        let mut draft = self.draft()?;
        for blob in add {
            draft.add(blob)?;
        }
        draft.file.sync_all()?;
        let _writer = self.writer.lock().unwrap();
        let head = self.snapshot();
        let mut index = (*head.index).clone();
        for id in remove {
            index.remove(id);
        }
        index.extend(draft.entries.clone());
        self.publish(draft, head.epoch, index)
    }
    fn publish(&self, draft: Draft, epoch: u64, index: Index) -> io::Result<Snapshot> {
        let epoch = epoch
            .checked_add(1)
            .ok_or_else(|| invalid("epoch exhausted"))?;
        if index.values().any(|x| x.pack == draft.id) {
            fs::rename(&draft.path, self.dir.join(pack_name(draft.id)))?;
            self.directory.sync_all()?;
        }
        let root = Snapshot {
            epoch,
            index: Arc::new(index),
        };
        let mut records = format!("CASGC1 {epoch}\n");
        use std::fmt::Write as _;
        for (id, e) in root.index.iter() {
            writeln!(records, "{id} {} {} {}", e.pack, e.start, e.len).unwrap();
        }
        let checksum = ObjectId::try_of(records.as_bytes())?;
        writeln!(records, "END {checksum}").unwrap();
        let temp = self.dir.join("CURRENT.new");
        let mut file = File::create(&temp)?;
        file.write_all(records.as_bytes())?;
        file.sync_all()?;
        fs::rename(temp, self.dir.join("CURRENT"))?;
        // The rename is already visible even if the following directory sync
        // fails. Keep the live process on that same committed root.
        *self.head.write().unwrap() = root.clone();
        self.directory.sync_all()?;
        Ok(root)
    }
    pub fn compact(&self) -> io::Result<Snapshot> {
        self.compact_after_mark(|| {})
    }
    fn compact_after_mark(&self, after_mark: impl FnOnce()) -> io::Result<Snapshot> {
        let _collector = self.collector.lock().unwrap();
        let (marked, candidates) = {
            let _writer = self.writer.lock().unwrap();
            let candidates = fs::read_dir(&self.dir)?
                .map(|e| e.map(|e| pack_id(&e.file_name().to_string_lossy())))
                .collect::<io::Result<Vec<_>>>()?;
            (self.snapshot(), candidates)
        };
        after_mark();
        let mut draft = self.draft()?;
        for id in marked.ids() {
            draft.add(&marked.get(id)?)?;
        }
        draft.file.sync_all()?;
        let _writer = self.writer.lock().unwrap();
        let latest = self.snapshot();
        let mut index = (*latest.index).clone();
        // Update only objects still reachable. A post-mark addition can reuse
        // the copied extent when the digest matches; its content is identical.
        for (id, entry) in &mut index {
            if let Some(copy) = draft.entries.get(id) {
                *entry = copy.clone();
            }
        }
        let head = self.publish(draft, latest.epoch, index)?;
        let live: BTreeSet<_> = head.index.values().map(|e| e.pack).collect();
        drop(_writer);
        // Subsequent commits cannot introduce a reference to an old, removed
        // pack. They retain extents from the current root or install new ones.
        for id in candidates
            .into_iter()
            .flatten()
            .filter(|id| !live.contains(id))
        {
            fs::remove_file(self.dir.join(pack_name(id)))?;
        }
        self.directory.sync_all()?;
        Ok(head)
    }
}
fn load_manifest(dir: &Path, text: &str) -> io::Result<Snapshot> {
    let (records, trailer) = text
        .rsplit_once("END ")
        .ok_or_else(|| invalid("missing trailer"))?;
    let expected = ObjectId::try_of(records.as_bytes())?.to_string();
    if trailer.strip_suffix('\n') != Some(&expected) {
        return Err(invalid("manifest digest mismatch"));
    }
    let number = |s: Option<&str>| {
        s.and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| invalid("invalid manifest number"))
    };
    let mut lines = records.lines();
    let epoch = number(lines.next().and_then(|s| s.strip_prefix("CASGC1 ")))?;
    let mut index = Index::new();
    let mut files = BTreeMap::new();
    for line in lines {
        let mut it = line.split_ascii_whitespace();
        let id = it
            .next()
            .ok_or_else(|| invalid("missing object ID"))?
            .parse::<ObjectId>()?;
        let pack = number(it.next())?;
        let start = number(it.next())?;
        let len = number(it.next())?;
        if it.next().is_some() {
            return Err(invalid("trailing fields"));
        }
        if let std::collections::btree_map::Entry::Vacant(entry) = files.entry(pack) {
            let f = File::open(dir.join(pack_name(pack)))?;
            let size = f.metadata()?.len();
            entry.insert((Arc::new(f), size));
        }
        let (file, size) = &files[&pack];
        if start.checked_add(len).is_none_or(|end| end > *size) {
            return Err(invalid("invalid pack extent"));
        }
        if index
            .insert(
                id,
                Extent {
                    pack,
                    file: file.clone(),
                    start,
                    len,
                },
            )
            .is_some()
        {
            return Err(invalid("duplicate object"));
        }
    }
    let root = Snapshot {
        epoch,
        index: Arc::new(index),
    };
    for id in root.ids() {
        root.get(id)?;
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "casgc-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn packs(path: &Path) -> usize {
        fs::read_dir(path)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| pack_id(&e.file_name().to_string_lossy()).is_some())
            .count()
    }
    #[test]
    fn sixteen_commits_between_mark_and_sweep_preserve_clones_and_latest() {
        let temp = Temp::new();
        let store = Arc::new(Store::open(&temp.0).unwrap());
        let blobs: Vec<_> = (0u8..16).map(|i| vec![i; 256]).collect();
        let refs: Vec<_> = blobs.iter().map(Vec::as_slice).collect();
        let old = store.commit(&[], &refs).unwrap();
        let start = Barrier::new(17);
        let done = Barrier::new(17);
        thread::scope(|threads| {
            for i in 0u8..16 {
                let store = &store;
                let (start, done) = (&start, &done);
                let old = old.clone();
                threads.spawn(move || {
                    start.wait();
                    let id = ObjectId::of(&[i; 256]);
                    let snap = store.commit(&[id], &[&[i + 32; 32]]).unwrap();
                    assert_eq!(
                        snap.get(ObjectId::of(&[i + 32; 32])).unwrap(),
                        vec![i + 32; 32]
                    );
                    assert_eq!(old.get(id).unwrap(), vec![i; 256]);
                    done.wait();
                });
            }
            store
                .compact_after_mark(|| {
                    start.wait();
                    done.wait();
                })
                .unwrap();
        });
        let first = store.snapshot();
        assert_eq!(first.ids().count(), 16);
        for i in 0u8..16 {
            assert_eq!(
                first.get(ObjectId::of(&[i + 32; 32])).unwrap(),
                vec![i + 32; 32]
            );
            assert!(first.get(ObjectId::of(&[i; 256])).is_err());
        }
        assert!(packs(&temp.0) >= 16);
        store.compact().unwrap();
        assert_eq!(packs(&temp.0), 1);
        for i in 0u8..16 {
            assert_eq!(old.get(ObjectId::of(&[i; 256])).unwrap(), vec![i; 256]);
            assert_eq!(
                first.get(ObjectId::of(&[i + 32; 32])).unwrap(),
                vec![i + 32; 32]
            );
        }
        drop(store);
        let reopened = Store::open(&temp.0).unwrap();
        assert_eq!(
            reopened.snapshot().ids().collect::<Vec<_>>(),
            first.ids().collect::<Vec<_>>()
        );
    }
    #[test]
    fn recovery_selects_only_atomic_root_across_truncation_boundaries() {
        let original = Temp::new();
        let s = Store::open(&original.0).unwrap();
        let pre = s.commit(&[], &[b"reachable", b"garbage"]).unwrap();
        s.commit(&[ObjectId::of(b"garbage")], &[]).unwrap();
        let before = fs::read(original.0.join("CURRENT")).unwrap();
        let old_pack = pre.index[&ObjectId::of(b"reachable")].pack;
        let old_bytes = fs::read(original.0.join(pack_name(old_pack))).unwrap();
        let live = s.compact().unwrap();
        let new_pack = live.index[&ObjectId::of(b"reachable")].pack;
        let new_bytes = fs::read(original.0.join(pack_name(new_pack))).unwrap();
        let after = fs::read(original.0.join("CURRENT")).unwrap();
        let verify = |dir: &Path, epoch| {
            let s = Store::open(dir).unwrap();
            assert_eq!(s.snapshot().epoch(), epoch);
            assert_eq!(s.snapshot().ids().count(), 1);
            assert_eq!(
                s.snapshot().get(ObjectId::of(b"reachable")).unwrap(),
                b"reachable"
            );
            assert_eq!(packs(dir), 1);
            assert!(!dir.join("CURRENT.new").exists());
        };
        for cut in 0..=new_bytes.len() {
            let d = Temp::new();
            fs::write(d.0.join("CURRENT"), &before).unwrap();
            fs::write(d.0.join(pack_name(old_pack)), &old_bytes).unwrap();
            fs::write(d.0.join(format!(".draft-{new_pack}")), &new_bytes[..cut]).unwrap();
            verify(&d.0, live.epoch() - 1);
            assert!(!d.0.join(format!(".draft-{new_pack}")).exists());
        }
        for cut in 0..=after.len() {
            let d = Temp::new();
            fs::write(d.0.join("CURRENT"), &before).unwrap();
            fs::write(d.0.join(pack_name(old_pack)), &old_bytes).unwrap();
            fs::write(d.0.join(pack_name(new_pack)), &new_bytes).unwrap();
            fs::write(d.0.join("CURRENT.new"), &after[..cut]).unwrap();
            verify(&d.0, live.epoch() - 1);
        }
        fs::write(original.0.join(pack_name(old_pack)), &old_bytes).unwrap();
        drop(s);
        verify(&original.0, live.epoch());
    }
    #[test]
    fn rejects_corruption_before_reclaiming_old_packs() {
        let t = Temp::new();
        let s = Store::open(&t.0).unwrap();
        assert!(Store::open(&t.0).is_err());
        let root = s.commit(&[], &[b"x"]).unwrap();
        let path = t.0.join(pack_name(root.index[&ObjectId::of(b"x")].pack));
        drop(s);
        fs::write(&path, b"y").unwrap();
        fs::write(t.0.join(pack_name(999)), b"keep for diagnosis").unwrap();
        assert!(Store::open(&t.0).is_err());
        assert_eq!(packs(&t.0), 2);
        fs::write(&path, b"").unwrap();
        assert!(Store::open(&t.0).is_err());
        assert_eq!(packs(&t.0), 2);
    }
    #[test]
    fn resurrection_after_mark_and_empty_root_reclamation() {
        let t = Temp::new();
        let s = Store::open(&t.0).unwrap();
        let id = ObjectId::of(b"resurrect");
        let old = s.commit(&[], &[b"resurrect"]).unwrap();
        s.commit(&[id], &[]).unwrap();
        let live = s
            .compact_after_mark(|| {
                s.commit(&[], &[&old.get(id).unwrap()]).unwrap();
            })
            .unwrap();
        assert_eq!(live.get(id).unwrap(), b"resurrect");
        s.commit(&[id], &[]).unwrap();
        assert_eq!(s.compact().unwrap().ids().count(), 0);
        assert_eq!(packs(&t.0), 0);
        assert_eq!(old.get(id).unwrap(), b"resurrect");
        assert_eq!(live.get(id).unwrap(), b"resurrect");
        drop(s);
        assert_eq!(Store::open(&t.0).unwrap().snapshot().ids().count(), 0);
    }
}
