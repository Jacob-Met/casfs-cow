use casfs_core::{ObjectId, Store};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Barrier,
    },
};
struct Dir(PathBuf);
static N: AtomicU64 = AtomicU64::new(0);
impl Dir {
    fn new() -> Self {
        let d = std::env::temp_dir().join(format!(
            "casfs-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&d).unwrap();
        Self(d)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}
#[test]
fn external_hash_vectors_and_strict_names() {
    for (input, expect) in [
        (
            b"abc".as_slice(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"".as_slice(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
    ] {
        let id = ObjectId::of(input);
        assert_eq!(id.to_string(), expect);
        assert_eq!(ObjectId::from_str(expect).unwrap(), id);
        assert!(ObjectId::from_str(&expect.to_uppercase()).is_err())
    }
    assert!(ObjectId::from_str("../etc/passwd").is_err());
}
#[test]
fn atomic_same_digest_contention_real_blocks_and_restart() {
    let dir = Dir::new();
    let db = Store::open(&dir.0).unwrap();
    let payload = (0..262144u32)
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let barrier = Arc::new(Barrier::new(12));
    std::thread::scope(|s| {
        for _ in 0..12 {
            let b = barrier.clone();
            let d = &db;
            let p = &payload;
            s.spawn(move || {
                b.wait();
                let id = d.put(p).unwrap();
                assert_eq!(d.get(id).unwrap(), *p);
            });
        }
    });
    let id = ObjectId::of(&payload);
    let path = dir.0.join(id.to_string());
    let m = fs::metadata(&path).unwrap();
    assert!(m.blocks() > 0);
    assert_eq!(m.nlink(), 1);
    assert_eq!(m.mode() & 0o222, 0);
    let reopened = Store::open(&dir.0).unwrap();
    assert_eq!(reopened.put(&payload).unwrap(), id);
    let again = fs::metadata(path).unwrap();
    assert_eq!((again.ino(), again.blocks()), (m.ino(), m.blocks()));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    assert_eq!(reopened.get(id).unwrap(), payload);
}
#[test]
fn corruption_is_not_dedup_success() {
    let d = Dir::new();
    let s = Store::open(&d.0).unwrap();
    let id = ObjectId::of(b"legitimate");
    assert_eq!(s.get(id).unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(s.put(b"legitimate").unwrap(), id);
    let p = d.0.join(id.to_string());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&p, b"tampered!!").unwrap();
    assert_eq!(s.get(id).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(
        s.put(b"legitimate").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(fs::read(p).unwrap(), b"tampered!!");
}

#[test]
fn failed_partial_input_is_cleaned_up() {
    use std::io::{self, Read};

    struct Fails;
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(ErrorKind::BrokenPipe, "upstream closed"))
        }
    }

    let dir = Dir::new();
    let store = Store::open(&dir.0).unwrap();
    let id = store.put(b"committed").unwrap();
    let source = (b"partial".as_slice()).chain(Fails);
    let error = store.put_reader(source).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    assert_eq!(store.verify(id).unwrap(), 9);
}

#[test]
fn racing_streams_with_distinct_and_identical_content() {
    use std::io::{self, Read};

    let dir = Dir::new();
    let store = Store::open(&dir.0).unwrap();
    let barrier = Barrier::new(8);
    let size = 256 * 1024 + 7;
    std::thread::scope(|scope| {
        for i in 0..8 {
            let db = &store;
            let start = &barrier;
            scope.spawn(move || {
                let byte = i % 4;
                start.wait();
                let id = db.put_reader(io::repeat(byte).take(size)).unwrap();
                assert_eq!(id, ObjectId::of(&vec![byte; size as usize]));
                assert_eq!(db.verify(id).unwrap(), size);
            });
        }
    });
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 4);
}

#[test]
fn verified_snapshot_survives_source_corruption_during_output() {
    use std::io::{self, Write};

    struct MutatingWriter {
        object: PathBuf,
        bytes: Vec<u8>,
    }
    impl Write for MutatingWriter {
        fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
            if self.bytes.is_empty() {
                fs::set_permissions(&self.object, fs::Permissions::from_mode(0o600))?;
                fs::write(&self.object, b"modified after verification")?;
            }
            self.bytes.write(chunk)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let dir = Dir::new();
    let store = Store::open(&dir.0).unwrap();
    let data = vec![0xb3; 1024 * 1024 + 17];
    let id = store.put_reader(data.as_slice()).unwrap();
    let mut writer = MutatingWriter {
        object: dir.0.join(id.to_string()),
        bytes: Vec::new(),
    };
    assert_eq!(store.get_to(id, &mut writer).unwrap(), data.len() as u64);
    assert_eq!(writer.bytes, data);
    let mut untouched = vec![0xc1];
    let error = store.get_to(id, &mut untouched).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(untouched, vec![0xc1]);
    let error = store.put_reader(data.as_slice()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn verified_descriptor_is_rewound_and_pinned_to_original_inode() {
    use std::io::Read;
    let dir = Dir::new();
    let store = Store::open(&dir.0).unwrap();
    let id = store.put(b"original inode").unwrap();
    let path = dir.0.join(id.to_string());
    let mut pinned = store.open_verified(id).unwrap();
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"replacement").unwrap();
    let mut bytes = Vec::new();
    pinned.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"original inode");
    assert_eq!(
        store.open_verified(id).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn prefix_donor_is_bounded_verified_and_pinned() {
    use std::{collections::HashSet, io::Read};
    let dir = Dir::new();
    let store = Store::open(&dir.0).unwrap();
    let prefix = [0x83; 256];
    let mut full = prefix.to_vec();
    full.push(0xff);
    let id = store.put(&full).unwrap();
    let candidates = HashSet::from([id]);
    assert!(store
        .find_prefix_donor(&prefix, &HashSet::new())
        .unwrap()
        .is_none());
    assert!(store
        .find_prefix_donor(&full, &candidates)
        .unwrap()
        .is_none());
    assert!(store.find_prefix_donor(&[], &candidates).unwrap().is_none());
    assert!(store
        .find_prefix_donor(&prefix[..255], &candidates)
        .unwrap()
        .is_none());
    let (actual, mut pinned) = store
        .find_prefix_donor(&prefix, &candidates)
        .unwrap()
        .unwrap();
    assert_eq!(actual, id);
    let mut reopened = store.open_verified_sized(id, full.len() as u64).unwrap();
    let mut reopened_bytes = Vec::new();
    reopened.read_to_end(&mut reopened_bytes).unwrap();
    assert_eq!(reopened_bytes, full);
    let path = dir.0.join(id.to_string());
    fs::remove_file(&path).unwrap();
    fs::write(&path, vec![0; full.len()]).unwrap();
    let mut bytes = Vec::new();
    pinned.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, full);
    assert_eq!(
        store
            .find_prefix_donor(&prefix, &candidates)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn wrong_sized_and_nonregular_prefix_candidates_are_never_donors() {
    use std::{collections::HashSet, fs::File, os::unix::fs::symlink};
    let dir = Dir::new();
    let db = Store::open(&dir.0).unwrap();
    let id = ObjectId::of(b"bounded\0");
    let candidates = HashSet::from([id]);
    let path = dir.0.join(id.to_string());
    assert!(db
        .find_prefix_donor(b"bounded", &candidates)
        .unwrap()
        .is_none());
    File::create(&path).unwrap().set_len(1 << 30).unwrap();
    assert_eq!(
        db.open_verified_sized(id, 8).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(
        db.find_prefix_donor(b"bounded", &candidates)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    fs::remove_file(&path).unwrap();
    let external = dir.0.join("ordinary");
    fs::write(&external, b"bounded\0").unwrap();
    symlink(&external, &path).unwrap();
    assert_eq!(
        db.find_prefix_donor(b"bounded", &candidates)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn origin_is_demand_only_and_clone_readers_share_one_installation() {
    use std::io::{Read, Write};
    let local = Dir::new();
    let origin = Dir::new();
    let source = Store::open(&origin.0).unwrap();
    let bytes = vec![0x61; 4 * 1024 * 1024];
    let id = source.put(&bytes).unwrap();
    let other = source.put(b"unrequested").unwrap();
    let store = Store::open_with_origin(&local.0, &origin.0).unwrap();
    assert!(store.origin_enabled());
    assert_eq!(store.fetch_stats(), Default::default());
    assert_eq!(fs::read_dir(&local.0).unwrap().count(), 0);
    let start = Arc::new(Barrier::new(12));
    let mut readers = Vec::new();
    for _ in 0..12 {
        let cache = store.clone();
        let start = start.clone();
        readers.push(std::thread::spawn(move || {
            start.wait();
            let mut file = cache.open_verified(id).unwrap();
            let inode = file.metadata().unwrap().ino();
            let mut head = [0; 8];
            file.read_exact(&mut head).unwrap();
            assert_eq!(head, [0x61; 8]);
            assert!(file.write(b"x").is_err());
            inode
        }));
    }
    let inodes: Vec<_> = readers.into_iter().map(|r| r.join().unwrap()).collect();
    let cache_inode = fs::metadata(local.0.join(id.to_string())).unwrap().ino();
    assert!(inodes.iter().all(|&ino| ino == cache_inode));
    let stats = store.fetch_stats();
    assert_eq!(stats.origin_gets, 1);
    assert_eq!(stats.fetched_bytes, bytes.len() as u64);
    assert_eq!(stats.cache_hits + stats.cache_misses, 12);
    assert!(stats.joined_waiters < stats.cache_misses);
    assert!(!local.0.join(other.to_string()).exists());
    fs::remove_file(origin.0.join(id.to_string())).unwrap();
    assert_eq!(store.get(id).unwrap(), bytes);
    assert_eq!(store.fetch_stats().origin_gets, 1);
    assert_eq!(store.fetch_stats().cache_hits, stats.cache_hits + 1);
}

#[test]
fn origin_rejects_digest_mismatch_and_never_populates_incidental_object() {
    let local = Dir::new();
    let origin = Dir::new();
    let wanted = ObjectId::of(b"requested data");
    let wrong = b"different data";
    let path = origin.0.join(wanted.to_string());
    fs::write(&path, wrong).unwrap();
    let store = Store::open_with_origin(&local.0, &origin.0).unwrap();
    let mut output = Vec::new();
    assert_eq!(
        store.get_to(wanted, &mut output).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert!(output.is_empty());
    assert_eq!(fs::read_dir(&local.0).unwrap().count(), 0);
    assert!(!local.0.join(ObjectId::of(wrong).to_string()).exists());
    assert_eq!(store.fetch_stats().origin_gets, 0);
    fs::write(path, b"requested data").unwrap();
    assert_eq!(store.verify(wanted).unwrap(), 14);
    assert_eq!(store.fetch_stats().fetched_bytes, 14);
    assert!(Store::open_with_origin(&local.0, &local.0).is_err());
}

#[test]
fn generation_chain_seeding_omits_payloads_and_origin_lookups() {
    use casfs_core::manifest::{Entry, EntryKind, Manifest};
    let local = Dir::new();
    let origin = Dir::new();
    let source = Store::open(&origin.0).unwrap();
    let payload = source.put(b"regular payload").unwrap();
    let base = Manifest::from_entries(0o755, vec![])
        .unwrap()
        .store(&source)
        .unwrap();
    let manifest = Manifest::from_entries(
        0o700,
        vec![Entry {
            path: b"file".to_vec(),
            kind: EntryKind::Regular {
                mode: 0o644,
                id: payload,
            },
        }],
    )
    .unwrap();
    let delta = manifest.store_delta(&source, base).unwrap();
    let cache = Store::open_with_origin(&local.0, &origin.0).unwrap();
    assert!(Manifest::load(&cache, delta).is_err());
    let chain = Manifest::metadata_objects(&source, delta).unwrap();
    assert_eq!(chain, vec![delta, base]);
    for id in chain {
        assert_eq!(
            cache.put_reader(source.open_verified(id).unwrap()).unwrap(),
            id
        );
    }
    assert_eq!(Manifest::load(&cache, delta).unwrap(), manifest);
    assert!(!local.0.join(payload.to_string()).exists());
    assert_eq!(cache.fetch_stats(), Default::default());
    let mut output = Vec::new();
    cache.get_to(payload, &mut output).unwrap();
    assert_eq!(output, b"regular payload");
}

#[test]
fn shared_flight_rechecks_cache_after_a_contended_shard() {
    use std::{
        fs::OpenOptions,
        os::unix::{fs::OpenOptionsExt, io::AsRawFd},
        time::{Duration, Instant},
    };
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    let cache = Dir::new();
    let origin = Dir::new();
    let locks = Dir::new();
    fs::set_permissions(&locks.0, fs::Permissions::from_mode(0o700)).unwrap();
    let bytes = b"independent processes can publish this payload";
    let id = Store::open(&origin.0).unwrap().put(bytes).unwrap();
    let shard = u8::from_str_radix(&id.to_string()[..2], 16).unwrap() & 63;
    let lockfile = locks.0.join(format!("flight-{shard:02x}.lock"));
    let holder = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lockfile)
        .unwrap();
    assert_eq!(unsafe { flock(holder.as_raw_fd(), 2) }, 0);
    let stores: Vec<_> = (0..4)
        .map(|_| Store::open_with_coordinated_origin(&cache.0, &origin.0, &locks.0).unwrap())
        .collect();
    let threads: Vec<_> = stores
        .iter()
        .cloned()
        .map(|s| std::thread::spawn(move || s.get(id)))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    while stores
        .iter()
        .any(|s| s.fetch_stats().coordination_waits != 1)
    {
        assert!(Instant::now() < deadline, "waiters not observed");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(holder);
    for t in threads {
        assert_eq!(t.join().unwrap().unwrap(), bytes);
    }
    let totals = stores.iter().fold((0, 0, 0), |(gets, reuses, fetched), s| {
        let stat = s.fetch_stats();
        (
            gets + stat.origin_gets,
            reuses + stat.coordination_reuses,
            fetched + stat.fetched_bytes,
        )
    });
    assert_eq!(totals, (1, 3, bytes.len() as u64));
    assert_eq!(fs::read_dir(&locks.0).unwrap().count(), 1);
    assert_eq!(fs::metadata(&lockfile).unwrap().len(), 0);
    assert!(stores.iter().all(Store::coordination_enabled));
    assert!(!Store::open_with_origin(&cache.0, &origin.0)
        .unwrap()
        .coordination_enabled());
}

#[test]
fn shared_flight_rejects_unstable_lock_entries_without_fetching() {
    use std::os::unix::fs::symlink;
    let cache = Dir::new();
    let origin = Dir::new();
    let locks = Dir::new();
    fs::set_permissions(&locks.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::open_with_coordinated_origin(&cache.0, &origin.0, &locks.0).is_err());
    fs::set_permissions(&locks.0, fs::Permissions::from_mode(0o700)).unwrap();
    let alias_parent = Dir::new();
    let alias = alias_parent.0.join("link");
    symlink(&locks.0, &alias).unwrap();
    assert!(Store::open_with_coordinated_origin(&cache.0, &origin.0, alias.join("")).is_err());
    let store = Store::open_with_coordinated_origin(&cache.0, &origin.0, &locks.0).unwrap();
    let id = Store::open(&origin.0).unwrap().put(b"cold").unwrap();
    let shard = u8::from_str_radix(&id.to_string()[..2], 16).unwrap() & 63;
    let path = locks.0.join(format!("flight-{shard:02x}.lock"));
    let unrelated = alias_parent.0.join("other");
    fs::write(&unrelated, b"preserved").unwrap();
    symlink(&unrelated, &path).unwrap();
    assert!(store.open_verified(id).is_err());
    fs::remove_file(&path).unwrap();
    fs::hard_link(&unrelated, &path).unwrap();
    assert!(store.open_verified(id).is_err());
    assert_eq!(fs::read(&unrelated).unwrap(), b"preserved");
    assert_eq!(store.fetch_stats().origin_gets, 0);
    assert!(!cache.0.join(id.to_string()).exists());
}
