//! Dedicated, non-authoritative origin cache. The directory flock serializes
//! admission and recency updates. Hashing and transfers run outside it.
use crate::{pinned, ObjectId, Store};
use std::{
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, ErrorKind, Seek},
    os::unix::{fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt}, io::AsRawFd},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

extern "C" { fn flock(fd: i32, operation: i32) -> i32; fn geteuid() -> u32; }
const SH: i32 = 1;
const EX: i32 = 2;
const NB: i32 = 4;

fn lock(f: &File, mode: i32) -> io::Result<()> {
    loop {
        if unsafe { flock(f.as_raw_fd(), mode) } == 0 { return Ok(()); }
        let e = io::Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted { return Err(e); }
    }
}

fn try_exclusive(f: &File) -> io::Result<bool> {
    match lock(f, EX | NB) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
        Err(e) => Err(e),
    }
}

fn invalid(s: &'static str) -> io::Error { io::Error::new(ErrorKind::InvalidData, s) }
fn no_space() -> io::Error { io::Error::from_raw_os_error(28) }

fn private_dir(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let m = fs::symlink_metadata(path)?;
            if m.is_dir() && m.uid() == unsafe { geteuid() } && m.mode() & 0o777 == 0o700 { Ok(()) }
            else { Err(invalid("invalid bounded cache subdirectory")) }
        }
        Err(e) => Err(e),
    }
}

fn metadata_file(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .custom_flags(pinned::O_NOFOLLOW | 0o4000).mode(0o600).open(path)?;
    check_metadata(&f)?;
    Ok(f)
}

fn check_metadata(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != unsafe { geteuid() } || m.mode() & 0o7777 != 0o600 || m.len() != 0 {
        return Err(invalid("invalid bounded cache metadata file"));
    }
    Ok(())
}

/// Charged bytes exclude directories and control records. Each payload and
/// reservation is rounded up to at least one filesystem I/O block. The
/// independently measured physical allocation uses st_blocks * 512.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BoundedCacheStats {
    pub max_bytes: u64,
    pub charge_unit: u64,
    pub resident_objects: u64,
    pub resident_bytes: u64,
    pub resident_allocated_bytes: u64,
    pub pinned_bytes: u64,
    pub evictable_bytes: u64,
    pub reserved_bytes: u64,
}

#[derive(Debug)]
pub(super) struct Tier {
    directory: File,
    source: Store,
    state: PathBuf,
    max: u64,
    unit: u64,
}

pub(super) struct Opened {
    pub file: File,
    pub miss: bool,
    pub waited: bool,
    pub fetched: Option<u64>,
}

struct Victim { used: SystemTime, id: ObjectId, charge: u64 }

struct Staging { path: PathBuf, file: File, published: bool }
impl Drop for Staging {
    fn drop(&mut self) { if !self.published { let _ = fs::remove_file(&self.path); } }
}

impl Tier {
    pub(super) fn open(path: &Path, local: &Store, origin: &File, max: u64) -> io::Result<Self> {
        if max == 0 { return Err(io::Error::new(ErrorKind::InvalidInput, "bounded cache capacity must be positive")); }
        let directory = pinned::directory_reader(path)?;
        let m = directory.metadata()?;
        if m.uid() != unsafe { geteuid() } || m.mode() & 0o7777 != 0o700 {
            return Err(io::Error::new(ErrorKind::InvalidInput, "bounded cache directory must be caller-owned and mode 0700"));
        }
        let root = pinned::fdpath(&directory);
        let canonical = fs::canonicalize(&root)?;
        for other in [fs::canonicalize(&local.root)?, fs::canonicalize(pinned::fdpath(origin))?] {
            if canonical.starts_with(&other) || other.starts_with(&canonical) {
                return Err(io::Error::new(ErrorKind::InvalidInput, "bounded cache must be disjoint from object directories"));
            }
        }
        let unit = m.blksize().max(1);
        let source = origin.metadata()?;
        let name = format!(".casfs-tier-v1-{:x}-{:x}-{:x}-{:x}-{max}-{unit}",
            local.directory_id.0, local.directory_id.1, source.dev(), source.ino());
        let state = root.join(&name);
        // Origin owns the pinned source descriptor for this tier's lifetime.
        // Keep loose and packed lookups anchored to that same directory inode.
        let source = Store {
            root: pinned::fdpath(origin).join("."),
            directory_id: (source.dev(), source.ino()), packs: Default::default(), origin: None,
        };
        let tier = Self { directory, source, state, max, unit };
        let _guard = tier.guard()?;
        for entry in fs::read_dir(&root)? {
            if entry?.file_name() != name.as_str() {
                return Err(io::Error::new(ErrorKind::InvalidInput, "nonempty directory or conflicting bounded cache configuration"));
            }
        }
        private_dir(&tier.state)?;
        for n in ["objects", "staging", "access", "locks"] { private_dir(&tier.state.join(n))?; }
        metadata_file(&tier.state.join("clock"))?;
        File::open(&tier.state)?.sync_all()?;
        tier.directory.sync_all()?;
        Ok(tier)
    }

    fn guard(&self) -> io::Result<File> {
        let guard = File::open(pinned::fdpath(&self.directory))?;
        lock(&guard, EX)?;
        Ok(guard)
    }

    fn charge(&self, len: u64) -> io::Result<u64> {
        len.max(1).div_ceil(self.unit).checked_mul(self.unit).ok_or_else(no_space)
    }

    fn object(&self, id: ObjectId) -> PathBuf { self.state.join("objects").join(id.to_string()) }
    fn access(&self, id: ObjectId) -> PathBuf { self.state.join("access").join(id.to_string()) }

    fn touch(&self, id: ObjectId, durable: bool) -> io::Result<()> {
        let clock = metadata_file(&self.state.join("clock"))?;
        let prior = clock.metadata()?.modified()?;
        let next = SystemTime::now().max(prior.checked_add(Duration::from_nanos(1)).ok_or_else(no_space)?);
        clock.set_modified(next)?;
        let mut now = clock.metadata()?.modified()?;
        if now <= prior {
            now = prior.checked_add(Duration::from_secs(2)).ok_or_else(no_space)?;
            clock.set_modified(now)?;
            now = clock.metadata()?.modified()?;
            if now <= prior { return Err(invalid("cache cannot persist LRU order")); }
        }
        let access = metadata_file(&self.access(id))?;
        access.set_modified(now)?;
        if durable {
            access.sync_all()?;
            clock.sync_all()?;
            File::open(self.state.join("access"))?.sync_all()?;
        }
        Ok(())
    }

    fn pin_hit(&self, id: ObjectId, touch: bool, expected: Option<u64>) -> io::Result<Option<File>> {
        let f = match pinned::regular_reader(&self.object(id)) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let size = Self::validate_resident(&f)?.len();
        if expected.is_some_and(|bytes| bytes != size) { return Err(invalid("cached chunk length differs from recipe")); }
        lock(&f, SH)?;
        if touch { self.touch(id, false)?; }
        Ok(Some(f))
    }

    fn validate_resident(f: &File) -> io::Result<fs::Metadata> {
        let m = f.metadata()?;
        if m.nlink() != 1 || m.uid() != unsafe { geteuid() } || m.mode() & 0o222 != 0 {
            return Err(invalid("invalid bounded cache payload"));
        }
        Ok(m)
    }

    fn hit(&self, id: ObjectId, expected: Option<u64>) -> io::Result<Option<File>> {
        let _guard = self.guard()?;
        self.pin_hit(id, true, expected)
    }

    fn verified(mut f: File, id: ObjectId) -> io::Result<File> {
        let m = f.metadata()?;
        pinned::read_verified(f.try_clone()?, &m, id, io::sink())?;
        f.rewind()?;
        Ok(f)
    }

    fn inventory(&self) -> io::Result<(BoundedCacheStats, Vec<Victim>)> {
        let mut stats = BoundedCacheStats { max_bytes:self.max, charge_unit:self.unit, ..Default::default() };
        let mut victims = Vec::new();
        for row in fs::read_dir(self.state.join("objects"))? {
            let row = row?;
            let id: ObjectId = row.file_name().to_str().ok_or_else(|| invalid("invalid cached object name"))?.parse()?;
            let f = pinned::regular_reader(&row.path())?;
            let m = Self::validate_resident(&f)?;
            let charge = self.charge(m.len())?;
            stats.resident_bytes = stats.resident_bytes.checked_add(charge).ok_or_else(no_space)?;
            stats.resident_allocated_bytes = stats.resident_allocated_bytes
                .checked_add(m.blocks().checked_mul(512).ok_or_else(no_space)?).ok_or_else(no_space)?;
            stats.resident_objects += 1;
            if try_exclusive(&f)? {
                // Recent recency writes may roll back after power loss.
                // A missing record means oldest; the bytes still verify.
                let used = match fs::symlink_metadata(self.access(id)) {
                    Ok(metadata) => metadata.modified()?,
                    Err(e) if e.kind() == ErrorKind::NotFound => SystemTime::UNIX_EPOCH,
                    Err(e) => return Err(e),
                };
                victims.push(Victim { used, id, charge });
                stats.evictable_bytes += charge;
            } else { stats.pinned_bytes += charge; }
        }
        let mut active_reservations = 0usize;
        for row in fs::read_dir(self.state.join("staging"))? {
            let row = row?;
            let id: ObjectId = row.file_name().to_str().ok_or_else(|| invalid("invalid cache reservation name"))?.parse()?;
            let f = match pinned::regular_reader(&row.path()) {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if try_exclusive(&f)? {
                // A dead writer released its kernel lock. Unpublished staging
                // can be discarded; a verified resident is never removed here.
                match fs::remove_file(row.path()) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                if !self.object(id).try_exists()? { let _ = fs::remove_file(self.access(id)); }
            } else {
                active_reservations += 1;
                stats.reserved_bytes = stats.reserved_bytes.checked_add(self.charge(f.metadata()?.len())?).ok_or_else(no_space)?;
            }
        }
        // An interrupted eviction or a failed publish can leave a zero-byte
        // recency record. Include all possible live records plus a fixed
        // cleanup batch so old orphans cannot starve behind resident entries.
        const CLEANUP_BATCH: usize = 64;
        let inspect = usize::try_from(stats.resident_objects).unwrap_or(usize::MAX)
            .saturating_add(active_reservations).saturating_add(CLEANUP_BATCH);
        let mut removed = 0;
        for row in fs::read_dir(self.state.join("access"))?.take(inspect) {
            let row = row?;
            let id: ObjectId = row.file_name().to_str().ok_or_else(|| invalid("invalid recency record name"))?.parse()?;
            if !self.object(id).try_exists()? && !self.state.join("staging").join(id.to_string()).try_exists()? {
                check_metadata(&pinned::regular_reader(&row.path())?)?;
                fs::remove_file(row.path())?;
                removed += 1;
                if removed == CLEANUP_BATCH { break; }
            }
        }
        Ok((stats, victims))
    }

    pub(super) fn stats(&self) -> io::Result<BoundedCacheStats> {
        let _guard = self.guard()?;
        Ok(self.inventory()?.0)
    }

    fn reserve(&self, id: ObjectId, size: u64) -> io::Result<Staging> {
        let _guard = self.guard()?;
        let charge = self.charge(size)?;
        if charge > self.max { return Err(no_space()); }
        let (stats, mut victims) = self.inventory()?;
        let required = stats.resident_bytes.checked_add(stats.reserved_bytes).and_then(|n| n.checked_add(charge)).ok_or_else(no_space)?;
        let needed = required.saturating_sub(self.max);
        if needed > stats.evictable_bytes { return Err(no_space()); }
        if needed > 0 {
            victims.sort_unstable_by_key(|v| (v.used, v.id));
            let mut freed = 0;
            for v in victims {
                fs::remove_file(self.object(v.id))?;
                match fs::remove_file(self.access(v.id)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                freed += v.charge;
                if freed >= needed { break; }
            }
        }
        let path = self.state.join("staging").join(id.to_string());
        let file = OpenOptions::new().create_new(true).read(true).write(true).mode(0o600).open(&path)?;
        let staged = Staging { path, file, published: false };
        lock(&staged.file, EX)?;
        staged.file.set_len(size)?;
        Ok(staged)
    }

    pub(super) fn get(&self, id: ObjectId, expected: Option<u64>) -> io::Result<Opened> {
        if let Some(f) = self.hit(id, expected)? {
            return Ok(Opened { file: Self::verified(f,id)?, miss:false, waited:false, fetched:None });
        }
        // Persistent bounded shard count. Distinct shards transfer concurrently.
        let shard = metadata_file(&self.state.join("locks").join(format!("{:02x}", id.0[0] & 63)))?;
        let waited = !try_exclusive(&shard)?;
        if waited { lock(&shard, EX)?; }
        if let Some(f) = self.hit(id, expected)? {
            return Ok(Opened { file: Self::verified(f,id)?, miss:true, waited, fetched:None });
        }
        let source = self.source.local_object(id)?;
        let size = source.len();
        // Check authenticated recipe length before reserving space or evicting
        // an unrelated resident. Ordinary whole-object callers have no claim.
        if expected.is_some_and(|bytes| bytes != size) { return Err(invalid("origin chunk length differs from recipe")); }
        let mut staged = self.reserve(id,size)?;
        if source.read(id, &mut staged.file)? != size { return Err(invalid("origin length changed")); }
        staged.file.set_permissions(Permissions::from_mode(0o400))?;
        staged.file.sync_all()?;
        let _guard = self.guard()?;
        let staging = File::open(self.state.join("staging"))?;
        let objects = File::open(self.state.join("objects"))?;
        let name = id.to_string();
        // Publish the access record durably before naming the payload. Later
        // hit timestamps can roll back after power loss without invalidating it.
        self.touch(id, true)?;
        pinned::rename_noreplace(&staging, name.as_ref(), &objects, name.as_ref())?;
        staged.published = true;
        drop(staged);
        objects.sync_all()?;
        staging.sync_all()?;
        let f = self.pin_hit(id, false, expected)?.ok_or_else(|| invalid("bounded cache publication missing"))?;
        Ok(Opened { file:f, miss:true, waited, fetched:Some(size) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, sync::{atomic::Ordering, Arc, Barrier}};

    struct Fixture { root: PathBuf, source: Store, local: Store, unit: u64 }
    impl Fixture {
        fn new() -> io::Result<Self> {
            let n = crate::TEMP.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!("casfs-tier-{}-{n}",std::process::id()));
            fs::create_dir(&root)?;
            for name in ["source","local","tier"] { private_dir(&root.join(name))?; }
            let unit = fs::metadata(root.join("tier"))?.blksize();
            Ok(Self { source:Store::open(root.join("source"))?,local:Store::open(root.join("local"))?,root,unit })
        }
        fn attach(&self, budget:u64) -> io::Result<Store> {
            Store::open_with_bounded_origin(&self.local.root, &self.source.root, self.root.join("tier"),budget)
        }
    }
    impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); } }

    #[test]
    fn bounded_pins_lru_packed_refill_and_authoritative_puts() -> io::Result<()> {
        let f = Fixture::new()?;
        let a=f.source.put(b"A")?; let b=f.source.put(b"B")?; let c=f.source.put(b"C")?;
        f.source.compact_loose(Default::default())?;
        let s = f.attach(2*f.unit)?;
        let aa=s.open_verified(a)?;
        let mut second_pin=aa.try_clone()?;
        drop(aa);
        assert_eq!(s.get(b)?,b"B");
        let cc=s.open_verified(c)?;
        let state=s.bounded_cache_stats()?.unwrap();
        assert_eq!((state.pinned_bytes,state.resident_objects,state.reserved_bytes),(2*f.unit,2,0));
        assert_eq!(s.get(b).unwrap_err().raw_os_error(),Some(28));
        assert_eq!(s.bounded_cache_stats()?.unwrap(),state);
        let mut buf=Vec::new();second_pin.read_to_end(&mut buf)?;assert_eq!(buf,b"A");
        drop(second_pin);
        assert_eq!(s.get(b)?,b"B");
        assert_eq!(s.put(b"B")?,b);
        drop(cc);
        // The independent authoritative put survives evictions and reopen.
        assert_eq!(f.local.get(b)?,b"B");
        assert_eq!(s.get(a)?,b"A");
        assert_eq!(s.get(c)?,b"C");
        assert_eq!(s.get(b)?,b"B");
        assert!(f.attach(f.unit).is_err());
        let reopened=f.attach(2*f.unit)?;
        assert_eq!(reopened.get(b)?,b"B");
        assert_eq!(reopened.get(a)?,b"A");
        assert_eq!(reopened.fetch_stats().origin_gets,0);
        assert_eq!(reopened.bounded_cache_stats()?.unwrap().resident_objects,2);
        Ok(())
    }

    #[test]
    fn oversize_and_bad_sha_never_become_cache_hits() -> io::Result<()> {
        let f=Fixture::new()?;
        let s=f.attach(f.unit)?;
        let large=f.source.put(&vec![7;f.unit as usize+1])?;
        assert_eq!(s.get(large).unwrap_err().raw_os_error(),Some(28));
        let id=ObjectId::of(b"good");
        fs::write(f.source.path(id), b"evil")?;
        assert_eq!(s.get(id).unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(s.fetch_stats().origin_gets,0);
        let stats=s.bounded_cache_stats()?.unwrap();
        assert_eq!((stats.resident_bytes,stats.reserved_bytes),(0,0));
        assert!(!f.local.path(id).exists());
        fs::write(f.source.path(id), b"good")?;
        assert_eq!(s.get(id)?,b"good");
        Ok(())
    }

    #[test]
    fn cache_recovers_missing_recency_and_bounds_orphan_cleanup() -> io::Result<()> {
        let f=Fixture::new()?;
        let s=f.attach(f.unit)?;
        let a=f.source.put(b"a")?;
        let b=f.source.put(b"b")?;
        assert_eq!(s.get(a)?,b"a");
        let tier=s.origin.as_ref().unwrap().tier.as_ref().unwrap();
        fs::remove_file(tier.access(a))?;
        for n in 0u16..100 {
            metadata_file(&tier.access(ObjectId::of(&n.to_be_bytes())))?;
        }
        let stats=tier.stats()?;
        assert_eq!(stats.evictable_bytes,f.unit);
        assert_eq!(fs::read_dir(tier.state.join("access"))?.count(),36);
        assert_eq!(s.get(b)?,b"b");
        assert_eq!(fs::read_dir(tier.state.join("access"))?.count(),1);
        Ok(())
    }

    #[test]
    fn separately_opened_clients_share_one_verified_fill() -> io::Result<()> {
        let f=Fixture::new()?;
        let bytes=vec![0x51;1024*1024];let id=f.source.put(&bytes)?;
        let barrier=Arc::new(Barrier::new(8));
        let mut threads=Vec::new();
        for _ in 0..8 {
            let s=f.attach(bytes.len() as u64)?;
            let b=barrier.clone();
            threads.push(std::thread::spawn(move || -> io::Result<u64> {
                b.wait();
                assert_eq!(s.verify(id)?,1024*1024);
                Ok(s.fetch_stats().origin_gets)
            }));
        }
        let mut gets=0;
        for t in threads { gets+=t.join().expect("reader thread")?; }
        assert_eq!(gets,1);
        Ok(())
    }
}
