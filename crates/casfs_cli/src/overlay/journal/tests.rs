use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

struct Fixture {
    dir: PathBuf,
    id: WalIdentity,
}

impl Fixture {
    fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "casfs-jed-{}-{}", std::process::id(), SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        for name in ["base", "store", "wal", "upper", "fresh"] {
            DirBuilder::new().mode(0o700).create(dir.join(name)).unwrap();
        }
        fs::write(dir.join("base/a"), b"lower").unwrap();
        fs::hard_link(dir.join("base/a"), dir.join("base/alias")).unwrap();
        let store = Store::open(dir.join("store")).unwrap();
        let base = Manifest::capture(&store, dir.join("base")).unwrap().store(&store).unwrap();
        Self { dir, id: WalIdentity { workspace: [1;16], epoch: [2;16], base } }
    }

    fn open(&self, resume: bool, limits: WalLimits) -> io::Result<Overlay> {
        let upper = self.dir.join(if resume { "fresh" } else { "upper" });
        Overlay::new_journaled(Store::open(self.dir.join("store"))?, &upper,
            &self.dir.join("wal"), self.id, limits, resume)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) { fs::remove_dir_all(&self.dir).unwrap(); }
}

fn bytes(file: &File) -> Vec<u8> {
    let mut data = vec![0; file.metadata().unwrap().len() as usize];
    file.read_exact_at(&mut data, 0).unwrap();
    data
}

#[test]
fn sealed_short_append_preserves_reply_fds_and_replays_atomic_attributes() {
    let f = Fixture::new();
    let limits = WalLimits { max_record_bytes: 64, ..WalLimits::default() };
    let mut live = f.open(false, limits).unwrap();
    let ino = live.lookup(ROOT, b"a").unwrap().ino;
    assert_eq!(live.lookup(ROOT, b"alias").unwrap().ino, ino);
    let h = live.open(b"alias", 2).unwrap();
    let (lower_fd, _, _) = live.read_span(h, 0, 9).unwrap();
    let added = live.write_with_flags(h, 700, b"-1234567", 0o2000).unwrap();
    assert_eq!(added, 5);
    assert_eq!(bytes(&lower_fd), b"lower");
    let (upper_fd, _, _) = live.read_span(h, 0, 20).unwrap();
    assert_eq!(bytes(&upper_fd), b"lower-1234");
    assert_eq!(upper_fd.write_at(b"bypass", 0).unwrap_err().raw_os_error(), Some(9));
    live.setattr_ino(ino, Some(7), Some(0o6755), 0o6000, Some(-77), Some(89)).unwrap();
    assert_eq!(bytes(&upper_fd), b"lower-1234");
    let expected = State::from_node(live.node(ino).unwrap());
    assert_eq!((expected.mode, expected.atime, expected.mtime), (0o755, -77, 89));
    let created = live.create(b"\xff", 0o611, 2).unwrap();
    let created_ino = live.lookup(ROOT, b"\xff").unwrap().ino;
    live.write(created, 2, b"raw").unwrap();
    live.sync(h, true).unwrap();
    let tip = live.journal_status().unwrap().0.last_seq;
    assert_eq!(tip, 4);
    assert_eq!(live.link(b"", b"unsupported").unwrap_err().raw_os_error(), Some(95));
    assert_eq!(live.snapshot().unwrap_err().raw_os_error(), Some(95));
    assert_eq!(live.journal_status().unwrap().0.last_seq, tip);
    drop(live);

    let mut recovered = f.open(true, limits).unwrap();
    assert_eq!(recovered.lookup(ROOT, b"alias").unwrap().ino, ino);
    let h = recovered.open(b"a", 0).unwrap();
    assert_eq!(bytes(&recovered.read_span(h, 0, 20).unwrap().0), b"lower-1");
    assert_eq!(State::from_node(recovered.node(ino).unwrap()), expected);
    assert_eq!(recovered.lookup(ROOT, b"\xff").unwrap().ino, created_ino);
    let new = recovered.open(b"\xff", 0).unwrap();
    assert_eq!(bytes(&recovered.read_span(new, 0, 20).unwrap().0), b"\0\0raw");
    assert_eq!(recovered.journal_status().unwrap().0.last_seq, tip);
    let h = recovered.open(b"alias", 2 | 0o1000).unwrap();
    assert_eq!(recovered.read_span(h, 0, 20).unwrap().2, 0);
    assert_eq!(recovered.journal_status().unwrap().0.last_seq, tip+1);
}

#[test]
fn impossible_sealed_state_aborts_recovery_before_publication() {
    let f = Fixture::new();
    let limits=WalLimits::default();
    let mut live=f.open(false, limits).unwrap();
    let ino=live.lookup(ROOT,b"a").unwrap().ino;
    let mut state=State::from_node(live.node(ino).unwrap());
    // A write has no authority to change mode, even in a CRC-valid sealed frame.
    state.mode ^= 0o400;
    let body=Edit::Write { ino, prior:5, offset:0, state, data:b"X" }.encode();
    live.journal.as_mut().unwrap().wal.append(&body).unwrap();
    drop(live);
    let log=f.dir.join("wal/wal.log");
    let before=fs::read(&log).unwrap();
    assert_eq!(f.open(true,limits).err().unwrap().kind(), io::ErrorKind::InvalidData);
    assert_eq!(fs::read(log).unwrap(),before);
    assert_eq!(fs::read_dir(f.dir.join("fresh")).unwrap().count(),0);
    let mut trailing=body;
    trailing.push(0);
    assert!(redo::decode(&trailing).is_err());
}

#[test]
fn preseal_failure_consumes_no_inode_or_sequence_and_after_seal_failure_fences() {
    let f=Fixture::new();
    let mut live=f.open(false,WalLimits::default()).unwrap();
    let id=live.next_ino;
    let stage=live.upper.join("journal-pending");
    fs::write(&stage,b"owned fixture blocks staging").unwrap();
    assert!(live.create(b"out",0o600,2).is_err());
    fs::remove_file(stage).unwrap();
    assert_eq!(live.next_ino,id);
    assert_eq!(live.journal_status().unwrap().0.last_seq,0);
    // rename of a staged regular over a directory fails after WAL sync.
    fs::create_dir(live.payload(id)).unwrap();
    assert!(live.create(b"out",0o600,2).is_err());
    assert!(live.lookup(ROOT,b"out").is_err());
    assert_eq!(live.journal_status().unwrap().0.last_seq,1);
    assert!(live.journal_status().unwrap().2);
    assert_eq!(live.create(b"other",0o600,2).unwrap_err().raw_os_error(),Some(5));
    fs::remove_dir(live.payload(id)).unwrap();
    drop(live);
    let mut resumed=f.open(true,WalLimits::default()).unwrap();
    assert_eq!(resumed.lookup(ROOT,b"out").unwrap().ino,id);
    assert_eq!(resumed.journal_status().unwrap().0.last_seq,1);
}

#[test]
fn sparse_replacement_and_replay_preserve_holes_eof_and_old_stream_position() {
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;
    const SIZE: u64 = 16 * 1024 * 1024;
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut view = f.open(false, limits).unwrap();
    let h = view.create(b"sparse", 0o600, 2).unwrap();
    let ino = view.lookup(ROOT, b"sparse").unwrap().ino;
    view.truncate_ino(ino, SIZE).unwrap();
    view.write(h, SIZE / 2, b"middle").unwrap();
    let (mut old, _, _) = view.read_span(h, 0, 1).unwrap();
    old.seek(SeekFrom::Start(1337)).unwrap();
    view.write(h, 4, b"head").unwrap();
    assert_eq!(old.stream_position().unwrap(), 1337);
    let mut old_head = [1; 4];
    old.read_exact_at(&mut old_head, 4).unwrap();
    assert_eq!(old_head, [0; 4]);
    view.write_with_flags(h, 2, b"end", 0o2000).unwrap();
    let check = |file: &File| {
        let stat = file.metadata().unwrap();
        assert_eq!(stat.len(), SIZE + 3);
        assert!(stat.blocks() * 512 < SIZE / 4, "staged hole was materialized");
        for (offset, expected) in [(0, &b"\0\0\0\0head"[..]), (SIZE/2, b"middle"),
                                   (SIZE-4, b"\0\0\0\0end")] {
            let mut actual = vec![0; expected.len()];
            file.read_exact_at(&mut actual, offset).unwrap();
            assert_eq!(actual, expected);
        }
    };
    check(&view.read_span(h, 0, 1).unwrap().0);
    drop(view);
    let mut replayed = f.open(true, limits).unwrap();
    let h = replayed.open(b"sparse", 0).unwrap();
    check(&replayed.read_span(h, 0, 1).unwrap().0);
}

#[test]
fn detached_export_preserves_the_wal_and_projects_v1_bytes_modes_and_aliases() {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut live = f.open(false, limits).unwrap();
    let handle = live.open(b"alias", 2).unwrap();
    let ino = live.lookup(ROOT, b"alias").unwrap().ino;
    live.write(handle, 1, b"XY").unwrap();
    live.setattr_ino(ino, None, Some(0o751), 0, Some(-1), Some(73)).unwrap();
    let created = live.create(b"\xff", 0o630, 2).unwrap();
    live.write(created, 3, b"X").unwrap();
    let sealed = live.journal_status().unwrap().0;
    drop(live);

    let log = f.dir.join("wal/wal.log");
    let bytes = fs::read(&log).unwrap();
    let mut file = OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(b"UWT1").unwrap();
    drop(file);
    let with_tail = fs::read(&log).unwrap();
    let store = Store::open(f.dir.join("store")).unwrap();
    let fresh = f.dir.join("fresh");
    let (manifest, result) = Overlay::export_journal(
        store.clone(), &fresh, &f.dir.join("wal"), f.id, limits, 9,
    ).unwrap();
    assert_eq!(result.last_seq, sealed.last_seq);
    assert_eq!(result.valid_bytes as usize, bytes.len());
    assert_eq!(result.tail_bytes, 4);
    assert_eq!(fs::read(&log).unwrap(), with_tail);
    assert_eq!(fs::read_dir(&fresh).unwrap().count(), 0);

    let restored = f.dir.join("detached");
    manifest.restore_new(&store, &restored).unwrap();
    let a = fs::metadata(restored.join("a")).unwrap();
    let alias = fs::metadata(restored.join("alias")).unwrap();
    assert_eq!((a.dev(), a.ino()), (alias.dev(), alias.ino()));
    assert_eq!(a.nlink(), 2);
    assert_eq!(a.mode() & 0o7777, 0o751);
    assert_eq!(fs::read(restored.join("a")).unwrap(), b"lXYer");
    use std::os::unix::ffi::OsStrExt;
    assert_eq!(
        fs::read(restored.join(std::ffi::OsStr::from_bytes(b"\xff"))).unwrap(),
        b"\0\0\0X",
    );
}

#[test]
fn export_refuses_complete_corruption_without_snapshotting_prior_callbacks() {
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut live = f.open(false, limits).unwrap();
    let handle = live.create(b"new", 0o600, 2).unwrap();
    live.write(handle, 0, b"dirty").unwrap();
    drop(live);
    let log = f.dir.join("wal/wal.log");
    let mut corrupt = fs::read(&log).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&log, &corrupt).unwrap();
    let objects = f.dir.join("store");
    let before: std::collections::BTreeSet<_> = fs::read_dir(&objects).unwrap()
        .map(|entry| entry.unwrap().file_name()).collect();
    let fresh = f.dir.join("fresh");
    let error = Overlay::export_journal(
        Store::open(&objects).unwrap(), &fresh, &f.dir.join("wal"), f.id, limits, 0,
    ).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(fs::read(&log).unwrap(), corrupt);
    assert_eq!(fs::read_dir(fresh).unwrap().count(), 0);
    let after: std::collections::BTreeSet<_> = fs::read_dir(objects).unwrap()
        .map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(before, after);
}

fn object_names(store: &Store) -> std::collections::BTreeSet<std::ffi::OsString> {
    fs::read_dir(store.object_directory()).unwrap()
        .map(|entry| entry.unwrap().file_name()).collect()
}

#[test]
fn sparse_export_refuses_before_installing_even_an_earlier_small_dirty_object() {
    const SPARSE_LEN: u64 = 16 << 20;
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut live = f.open(false, limits).unwrap();
    let early = live.create(b"00-first", 0o600, 2).unwrap();
    live.write(early, 0, b"small").unwrap();
    live.create(b"z-sparse", 0o600, 2).unwrap();
    let ino = live.lookup(ROOT, b"z-sparse").unwrap().ino;
    live.truncate_ino(ino, SPARSE_LEN).unwrap();
    drop(live);

    let wal = f.dir.join("wal");
    let log = fs::read(wal.join("wal.log")).unwrap();
    let store = Store::open(f.dir.join("store")).unwrap();
    let objects = object_names(&store);
    let upper = f.dir.join("fresh");
    // Two 5-byte files plus the entire sparse logical EOF are chargeable.
    for budget in [1024, SPARSE_LEN + 9] {
        let err = Overlay::export_journal(store.clone(), &upper, &wal, f.id, limits, budget)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(object_names(&store), objects);
        assert_eq!(fs::read(wal.join("wal.log")).unwrap(), log);
        assert_eq!(fs::read_dir(&upper).unwrap().count(), 0);
    }
}

#[test]
fn export_charges_separate_equal_lower_inodes_and_counts_a_hardlink_only_once() {
    let mut f = Fixture::new();
    let store = Store::open(f.dir.join("store")).unwrap();
    fs::write(f.dir.join("base/equal"), b"lower").unwrap();
    f.id.base = Manifest::capture(&store, f.dir.join("base")).unwrap().store(&store).unwrap();
    let limits = WalLimits::default();
    drop(f.open(false, limits).unwrap());
    let export = |budget| Overlay::export_journal(store.clone(), &f.dir.join("fresh"),
        &f.dir.join("wal"), f.id, limits, budget);
    assert_eq!(export(9).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(export(10).unwrap().0.entries().len(), 3);

    // A wrong but equally long local payload still incurs its full size.
    // Budget refusal precedes payload hashing; the manager separately verifies
    // every distinct exported regular ID before it can report success.
    let id = store.put(b"lower").unwrap();
    let wrong = f.dir.join("wrong-payload");
    fs::write(&wrong, b"wrong").unwrap();
    fs::rename(wrong, store.object_directory().join(id.to_string())).unwrap();
    assert_eq!(export(9).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(store.verify(id).unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[test]
fn export_allows_zero_budget_when_the_replayed_regular_files_are_empty() {
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut live = f.open(false, limits).unwrap();
    let ino = live.lookup(ROOT, b"a").unwrap().ino;
    live.truncate_ino(ino, 0).unwrap();
    drop(live);
    let store = Store::open(f.dir.join("store")).unwrap();
    let (manifest, _) = Overlay::export_journal(store, &f.dir.join("fresh"),
        &f.dir.join("wal"), f.id, limits, 0).unwrap();
    assert_eq!(manifest.entries().len(), 2);
}

#[test]
fn held_replaced_inode_is_writable_but_does_not_survive_replay() {
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut v = f.open(false, limits).unwrap();
    let name = b"victim-\xff";
    let source = v.resolve(b"a").unwrap();
    let h = v.create(name, 0o640, 2).unwrap();
    let victim = v.by_handle(h).unwrap().ino;
    v.write(h, 0, b"old").unwrap();
    let (old_reply, _, _) = v.read_span(h, 0, 3).unwrap();
    let tip = v.journal_status().unwrap().0.last_seq;
    assert_eq!(v.rename(b"a", b"alias", 1).unwrap_err().raw_os_error(), Some(17));
    v.rename(b"a", b"alias", 0).unwrap();
    assert_eq!(v.journal_status().unwrap().0.last_seq, tip);
    v.rename(b"a", name, 0).unwrap();
    assert!(v.resolve(b"a").is_err());
    assert_eq!(v.resolve(name).unwrap(), source);
    assert_eq!(v.resolve(b"alias").unwrap(), source);
    assert_eq!(v.inode_attr(victim).unwrap().nlink, 0);
    v.write_with_flags(h, 900, b"-held", 0o2000).unwrap();
    v.setattr_ino(victim, Some(6), Some(0o604), 0, Some(-10), Some(20)).unwrap();
    v.sync(h, false).unwrap();
    assert_eq!(bytes(&old_reply), b"old");
    assert_eq!(bytes(&v.read_span(h, 0, 6).unwrap().0), b"old-he");
    let lost = v.inode_attr(victim).unwrap();
    assert_eq!((lost.mode & 0o7777, lost.atime_ns, lost.mtime_ns), (0o604, -10, 20));
    v.release(h).unwrap();
    assert!(!v.nodes.contains_key(&victim));
    assert!(!v.payload(victim).exists());
    let h = v.create(b"after", 0o600, 2).unwrap();
    let after = v.by_handle(h).unwrap().ino;
    assert!(after > victim);
    let tip = v.journal_status().unwrap().0.last_seq;
    drop(v);

    let recovered = f.open(true, limits).unwrap();
    assert_eq!(recovered.resolve(name).unwrap(), source);
    assert_eq!(recovered.resolve(b"after").unwrap(), after);
    assert!(!recovered.nodes.contains_key(&victim));
    assert!(!recovered.payload(victim).exists());
    assert_eq!(recovered.journal_status().unwrap().0.last_seq, tip);
    drop(recovered);
    let (manifest, summary) = Overlay::export_journal(
        Store::open(f.dir.join("store")).unwrap(), &f.dir.join("fresh"),
        &f.dir.join("wal"), f.id, limits, 5
    ).unwrap();
    assert_eq!(summary.last_seq, tip);
    assert_eq!(manifest.entries().len(), 3);
}

#[test]
fn rename_checks_bindings_and_rejects_noncanonical_wire() {
    let f = Fixture::new();
    let mut v = f.open(false, WalLimits::default()).unwrap();
    let ino = v.resolve(b"a").unwrap();
    let plan = namespace::RenamePlan {
        ino, from: ROOT, to: ROOT, source: b"a", dest: b"raw\xff", flags: 0, victim: None,
    };
    let body = Edit::Rename { plan, kinds: None, detach_ns: None, move_ns: -3 }.encode();
    assert_eq!(body.len(), 58 + 1 + 4);
    assert_eq!(&body[..5], b"JED1\x04");
    let Edit::Rename { plan: got, kinds: None, detach_ns, move_ns } = redo::decode(&body).unwrap() else {
        panic!("rename expected");
    };
    assert_eq!((got, detach_ns, move_ns), (plan, None, -3));
    let mut bad = body.clone();
    bad[37] = 2;
    assert!(redo::decode(&bad).is_err());
    let mut bad = body.clone();
    bad[45] = 9;
    assert!(redo::decode(&bad).is_err());
    let mut bad = body;
    bad.push(0);
    assert!(redo::decode(&bad).is_err());
    let tip = v.journal_status().unwrap().0.last_seq;
    for wrong in [
        namespace::RenamePlan { source: b"missing", ..plan },
        namespace::RenamePlan { dest: b"alias", ..plan },
        namespace::RenamePlan { victim: Some(991), ..plan },
    ] {
        assert!(v.journal_rename(wrong).is_err());
    }
    assert_eq!(v.journal_status().unwrap().0.last_seq, tip);
    assert_eq!(v.resolve(b"a").unwrap(), ino);
}

#[test]
fn failed_orphan_prune_preserves_compatible_tail() {
    use std::io::Write;
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut live = f.open(false, limits).unwrap();
    let h = live.create(b"target", 0o600, 2).unwrap();
    let victim = live.by_handle(h).unwrap().ino;
    live.release(h).unwrap();
    live.rename(b"a", b"target", 0).unwrap();
    assert!(!live.nodes.contains_key(&victim));
    drop(live);

    let wal_dir = f.dir.join("wal");
    let log = wal_dir.join("wal.log");
    OpenOptions::new().append(true).open(&log).unwrap().write_all(b"UWT").unwrap();
    let original = fs::read(&log).unwrap();
    let store = Store::open(f.dir.join("store")).unwrap();
    let base = Manifest::load(&store, f.id.base).unwrap();
    let mut view = Overlay::new(store, &base, &f.dir.join("fresh")).unwrap();
    view.begin_replay().unwrap();
    let result = LockedWal::resume_with_state(
        &wal_dir, f.id, limits, &mut view, |v, _, body| v.replay_edit(body),
        |v, summary| {
            assert_eq!(summary.tail_bytes, 3);
            assert!(v.nodes.contains_key(&victim));
            // Make only the owned private replay inode fail regular-file removal.
            let path = v.payload(victim);
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            v.finish_replay()
        },
    );
    assert!(result.is_err());
    assert_eq!(fs::read(&log).unwrap(), original);
    fs::remove_dir(view.payload(victim)).unwrap();
    drop(view);
    let recovered = f.open(true, limits).unwrap();
    assert_eq!(recovered.journal_status().unwrap().1, 3);
    assert!(!recovered.nodes.contains_key(&victim));
    assert_eq!(fs::read(&log).unwrap(), original[..original.len()-3]);
}

#[test]
fn hardlink_and_last_unlink_preserve_aliases_handles_and_export() -> io::Result<()> {
    use casfs_core::manifest::EntryKind;
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut live = f.open(false, limits)?;
    let linked = live.resolve(b"a")?;
    let original = State::from_node(live.node(linked)?);
    let alias = b"\xff-kept";
    live.link(b"a", alias)?;
    assert_eq!(live.resolve(alias)?, linked);
    assert_eq!(live.inode_attr(linked)?.nlink, 3);
    let target_state = State::from_node(live.node(linked)?);
    assert_eq!((target_state.atime, target_state.mtime), (original.atime, original.mtime));
    assert_eq!(live.node(ROOT)?.times.modified, target_state.ctime);
    live.unlink(b"alias")?;
    assert_eq!(live.inode_attr(linked)?.nlink, 2);

    let h = live.create(b"ephemeral", 0o640, 2)?;
    let removed = live.lookup(ROOT, b"ephemeral")?.ino;
    live.write(h, 0, b"before")?;
    let (old, _, _) = live.read_span(h, 0, 6)?;
    live.unlink(b"ephemeral")?;
    assert_eq!(live.inode_attr(removed)?.nlink, 0);
    assert_eq!(live.node(ROOT)?.times.changed, live.node(removed)?.times.changed);
    assert_eq!(live.resolve(b"ephemeral").unwrap_err().raw_os_error(), Some(2));
    live.write_with_flags(h, 900, b"!", 0o2000)?;
    live.setattr_ino(removed, Some(5), None, 0, Some(-1), Some(2))?;
    live.sync(h, false)?;
    assert_eq!(bytes(&old), b"before");
    assert_eq!(bytes(&live.read_span(h, 0, 5)?.0), b"befor");
    live.release(h)?;
    assert_eq!(live.inode_attr(removed)?.nlink, 0);
    live.forget(removed, 1)?;
    assert!(!live.nodes.contains_key(&removed));
    let tip = live.journal_status().unwrap().0.last_seq;
    let root_state = State::from_node(live.node(ROOT)?);
    let linked_state = State::from_node(live.node(linked)?);
    drop(live);

    let mut restored = f.open(true, limits)?;
    assert_eq!(restored.resolve(alias)?, restored.resolve(b"a")?);
    assert_eq!(restored.inode_attr(linked)?.nlink, 2);
    assert!(!restored.nodes.contains_key(&removed));
    assert!(!restored.payload(removed).exists());
    assert_eq!(State::from_node(restored.node(ROOT)?), root_state);
    assert_eq!(State::from_node(restored.node(linked)?), linked_state);
    assert_eq!(restored.journal_status().unwrap().0.last_seq, tip);
    drop(restored);
    let (manifest, receipt) = Overlay::export_journal(Store::open(f.dir.join("store"))?,
        &f.dir.join("fresh"), &f.dir.join("wal"), f.id, limits, 5)?;
    assert_eq!(receipt.last_seq, tip);
    let entries = manifest.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, b"a");
    assert_eq!(entries[1].path, alias);
    assert_eq!(entries[1].kind, EntryKind::Alias { primary: 0 });
    Ok(())
}

#[test]
fn link_records_reject_wrong_bindings_noncanonical_bytes_and_orphan_resurrection() -> io::Result<()> {
    use redo::BindingOp::{Link, Unlink};
    let f = Fixture::new();
    let mut view = f.open(false, WalLimits::default())?;
    let h = view.create(b"other", 0o600, 2)?;
    let other = view.by_handle(h)?.ino;
    let ino = view.resolve(b"a")?;
    let body = |op, ino, parent, name: &[u8]| Edit::Binding { op, ino, parent, now: -91, name }.encode();
    for (op, tag) in [(Link, 5), (Unlink, 6)] {
        let good = body(op, ino, ROOT, b"\xffz");
        assert_eq!((good.len(), good[4]), (33, tag));
        assert_eq!(&good[5..13], &ino.to_be_bytes());
        assert_eq!(&good[21..29], &(-91i64).to_be_bytes());
        assert_eq!(&good[29..], b"\0\x02\xffz");
        let Edit::Binding { op: actual, ino: id, parent, now, name } = redo::decode(&good)? else {
            panic!("binding expected");
        };
        assert_eq!((actual, id, parent, now, name), (op, ino, ROOT, -91, &b"\xffz"[..]));
        for bad in [body(op, 0, ROOT, b"x"), body(op, ino, 0, b"x"),
                    body(op, ino, ROOT, b"."), body(op, ino, ROOT, &vec![1; 256]),
                    good[..good.len()-1].to_vec(), [good.as_slice(), &[0]].concat()] {
            assert!(redo::decode(&bad).is_err());
        }
    }
    view.unlink(b"other")?;
    assert_eq!(view.inode_attr(other)?.nlink, 0);
    let original = fs::read(f.dir.join("wal/wal.log"))?;
    for record in [body(Link, other, ROOT, b"resurrect"), body(Link, ino, ROOT, b"alias"),
                   body(Unlink, other, ROOT, b"a"), body(Unlink, ino, ROOT, b"missing"),
                   body(Link, ino, ino, b"not-a-dir"), body(Link, ROOT, ROOT, b"directory")] {
        assert_eq!(view.replay_edit(&record).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
    assert_eq!(view.resolve(b"a")?, ino);
    assert_eq!(view.inode_attr(ino)?.nlink, 2);
    assert!(view.resolve(b"resurrect").is_err());
    assert_eq!(fs::read(f.dir.join("wal/wal.log"))?, original);
    Ok(())
}

#[test]
fn link_unlink_refusals_and_exhausted_quota_preserve_log_bindings_and_times() -> io::Result<()> {
    let mut f = Fixture::new();
    fs::create_dir(f.dir.join("base/dir"))?;
    std::os::unix::fs::symlink("a", f.dir.join("base/symlink"))?;
    let store = Store::open(f.dir.join("store"))?;
    f.id.base = Manifest::capture(&store, f.dir.join("base"))?.store(&store)?;
    let mut view = f.open(false, WalLimits { max_records: 1, ..WalLimits::default() })?;
    view.link(b"a", b"dir/third")?;
    let log = f.dir.join("wal/wal.log");
    let original = fs::read(&log)?;
    let id = view.resolve(b"a")?;
    let state = State::from_node(view.node(id)?);
    for name in [&b"dir"[..], b"symlink"] {
        assert_eq!(view.link(name, b"invalid").unwrap_err().raw_os_error(), Some(95));
        let expected = if name == b"dir" { 95 } else { 28 };
        assert_eq!(view.unlink(name).unwrap_err().raw_os_error(), Some(expected));
    }
    assert_eq!(view.link(b"missing", b"no").unwrap_err().raw_os_error(), Some(2));
    assert_eq!(view.link(b"a", b"alias").unwrap_err().raw_os_error(), Some(17));
    assert_eq!(view.unlink(b"dir/third").unwrap_err().raw_os_error(), Some(28));
    assert_eq!(view.link(b"a", b"fourth").unwrap_err().raw_os_error(), Some(28));
    assert_eq!(view.resolve(b"dir/third")?, id);
    assert_eq!(view.inode_attr(id)?.nlink, 3);
    assert_eq!(State::from_node(view.node(id)?), state);
    assert_eq!(fs::read(log)?, original);
    Ok(())
}

#[test]
fn failed_last_unlink_install_fences_until_fresh_replay() -> io::Result<()> {
    let f = Fixture::new();
    let mut view = f.open(false, WalLimits::default())?;
    let handle = view.create(b"last", 0o600, 2)?;
    let ino = view.by_handle(handle)?.ino;
    view.release(handle)?;
    let payload = view.payload(ino);
    fs::remove_file(&payload)?;
    fs::create_dir(&payload)?;
    let before = view.journal_status().unwrap().0.last_seq;
    assert!(view.unlink(b"last").is_err());
    let (sealed, _, fenced) = view.journal_status().unwrap();
    assert!(fenced);
    assert_eq!(sealed.last_seq, before + 1);
    assert_eq!(view.resolve(b"last")?, ino);
    assert_eq!(view.link(b"a", b"nope").unwrap_err().raw_os_error(), Some(5));
    assert_eq!(view.journal_status().unwrap().0.last_seq, sealed.last_seq);
    fs::remove_dir(&payload)?;
    drop(view);
    let fresh = f.open(true, WalLimits::default())?;
    assert!(fresh.resolve(b"last").is_err());
    assert!(!fresh.nodes.contains_key(&ino));
    assert_eq!(fresh.journal_status().unwrap().0.last_seq, sealed.last_seq);
    Ok(())
}

#[test]
fn journal_directories_preserve_parent_counts_next_inode_and_detached_handle_lifetime() -> io::Result<()> {
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut live = f.open(false, limits)?;
    let next = live.next_ino;
    live.mkdir(b"first", 0o2751)?;
    assert_eq!(live.resolve(b"first")?, next);
    let first = live.inode_attr(next)?;
    let root = live.inode_attr(ROOT)?;
    assert_eq!(first.mode & 0o7777, 0o2751);
    assert_eq!((first.nlink, root.nlink), (2, 3));
    assert_eq!((first.atime_ns, first.mtime_ns), (first.ctime_ns, first.ctime_ns));
    assert_eq!((root.mtime_ns, root.ctime_ns), (first.ctime_ns, first.ctime_ns));
    live.mkdir(b"first/\xff", 0o710)?;
    let child = live.resolve(b"first/\xff")?;
    assert_eq!(child, next + 1);
    assert_eq!(live.inode_attr(next)?.nlink, 3);
    assert_eq!(live.directory(child)?.parent, next);
    let log = f.dir.join("wal/wal.log");
    let two = fs::read(&log)?;
    assert_eq!(live.rmdir(b"first").unwrap_err().raw_os_error(), Some(39));
    assert_eq!(live.rmdir(b"a").unwrap_err().raw_os_error(), Some(20));
    assert_eq!(live.mkdir(b"first", 0o600).unwrap_err().raw_os_error(), Some(17));
    assert_eq!(fs::read(&log)?, two);
    let handle = live.open_dir_ino(child)?;
    live.rmdir(b"first/\xff")?;
    assert_eq!(live.inode_attr(child)?.nlink, 0);
    assert_eq!(live.inode_attr(next)?.nlink, 2);
    assert!(live.readdir_ino(live.by_handle(handle)?.ino)?.is_empty());
    assert_eq!(live.inode_attr(next)?.mtime_ns, live.inode_attr(child)?.ctime_ns);
    let after = fs::read(&log)?;
    for body in [
        Edit::Mkdir { ino: live.next_ino, parent: child, mode: 0o711, now: -5, name: b"orphan" },
        Edit::Create { ino: live.next_ino, parent: child, mode: 0o600, now: -5, name: b"orphan" },
    ] {
        assert_eq!(live.replay_edit(&body.encode()).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
    assert_eq!(fs::read(&log)?, after);
    live.release(handle)?;
    assert!(!live.nodes.contains_key(&child));
    live.mkdir(b"first/\xff", 0o755)?;
    let replaced = live.resolve(b"first/\xff")?;
    assert_eq!(replaced, child + 1);
    let parent_state = State::from_node(live.node(next)?);
    let child_state = State::from_node(live.node(replaced)?);
    drop(live);
    let mut restored = f.open(true, limits)?;
    assert_eq!(restored.resolve(b"first/\xff")?, replaced);
    assert_eq!(restored.inode_attr(next)?.nlink, 3);
    assert!(!restored.nodes.contains_key(&child));
    assert_eq!(State::from_node(restored.node(next)?), parent_state);
    assert_eq!(State::from_node(restored.node(replaced)?), child_state);
    assert_eq!(restored.next_ino, replaced + 1);
    Ok(())
}

#[test]
fn mkdir_rmdir_reject_impossible_records_and_exhausted_quota_without_mutating() -> io::Result<()> {
    let mut f = Fixture::new();
    std::os::unix::fs::symlink("a", f.dir.join("base/sym"))?;
    let store = Store::open(f.dir.join("store"))?;
    f.id.base = Manifest::capture(&store, f.dir.join("base"))?.store(&store)?;
    let mut v = f.open(false, WalLimits { max_records: 1, ..WalLimits::default() })?;
    let before = v.next_ino;
    let record = |ino, parent, name: &[u8]| Edit::Mkdir {
        ino, parent, mode: 0o711, now: -41, name,
    }.encode();
    let mk = record(before, ROOT, b"\xff");
    assert_eq!((&mk[..5], mk.len()), (&b"JED1\x07"[..], 34));
    let Edit::Mkdir { ino, parent, mode, now, name } = redo::decode(&mk)? else {
        panic!("mkdir expected");
    };
    assert_eq!((ino, parent, mode, now, name), (before, ROOT, 0o711, -41, &b"\xff"[..]));
    let mut mode_overflow = mk.clone();
    mode_overflow[21] = 0x80;
    for invalid in [mode_overflow, record(0, ROOT, b"x"), record(before, 0, b"x"),
        record(before, ROOT, b"."), mk[..mk.len()-1].to_vec(), [mk.as_slice(), &[0]].concat()] {
        assert!(redo::decode(&invalid).is_err());
    }
    for invalid in [record(before+1, ROOT, b"new"), record(before, ROOT, b"alias"),
        record(before, v.resolve(b"a")?, b"not-dir")] {
        assert!(v.replay_edit(&invalid).is_err());
        assert_eq!(v.next_ino, before);
    }
    v.mkdir(b"keep", 0o720)?;
    let log = f.dir.join("wal/wal.log");
    let bytes = fs::read(&log)?;
    let remove = |ino, name: &[u8]| Edit::Binding {
        op: redo::BindingOp::RemoveDir, ino, parent: ROOT, now: 10, name
    }.encode();
    let rm = remove(before, b"keep");
    assert_eq!((&rm[..5], rm.len()), (&b"JED1\x08"[..], 35));
    let wrong = remove(before, b"a");
    assert_eq!(v.replay_edit(&wrong).unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(v.rmdir(b"sym").unwrap_err().raw_os_error(), Some(95));
    assert_eq!(v.mkdir(b"other", 0o700).unwrap_err().raw_os_error(), Some(28));
    assert_eq!(v.rmdir(b"keep").unwrap_err().raw_os_error(), Some(28));
    assert_eq!(v.resolve(b"keep")?, before);
    assert_eq!(v.next_ino, before + 1);
    assert_eq!(fs::read(log)?, bytes);
    Ok(())
}

#[test]
fn symlink_alias_replacement_and_detached_checkout_preserve_opaque_targets() -> io::Result<()> {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    let mut f = Fixture::new();
    let store = Store::open(f.dir.join("store"))?;
    let base = f.dir.join("base");
    let target = b"../absent/\xff";
    std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(target), base.join("sym"))?;
    fs::hard_link(base.join("sym"), base.join("sym2"))?;
    f.id.base = Manifest::capture(&store, &base)?.store(&store)?;
    let limits = WalLimits::default();
    let mut v = f.open(false, limits)?;
    let sym = v.resolve(b"sym")?;
    assert_eq!(v.resolve(b"sym2")?, sym);
    v.rename(b"sym", b"sym2", 0)?;
    assert_eq!(v.journal_status().unwrap().0.last_seq, 0);
    let victim = v.create(b"old", 0o600, 2)?;
    v.write(victim, 0, b"before")?;
    let gone = v.by_handle(victim)?.ino;
    v.rename(b"sym", b"old", 0)?;
    assert_eq!(v.readlink(b"old")?, target);
    v.write(victim, 0, b"AFTER!")?;
    assert_eq!(bytes(&v.read_span(victim, 0, 6)?.0), b"AFTER!");
    v.release(victim)?;
    v.symlink(b"/absolute/dangling", b"new")?;
    let detached = v.lookup(ROOT, b"new")?.ino;
    v.rename(b"a", b"new", 0)?;
    assert_eq!(v.readlink_ino(detached)?, b"/absolute/dangling");
    assert_eq!(v.inode_attr(detached)?.nlink, 0);
    v.forget(detached, 1)?;
    v.symlink(b"../also/dangling", b"drop")?;
    v.unlink(b"drop")?;
    drop(v);

    let v = f.open(true, limits)?;
    assert_eq!(v.resolve(b"sym2")?, v.resolve(b"old")?);
    assert_eq!(v.readlink(b"old")?, target);
    assert!(!v.nodes.contains_key(&gone));
    assert!(!v.nodes.contains_key(&detached));
    drop(v);
    let (manifest, _) = Overlay::export_journal(store.clone(), &f.dir.join("fresh"),
        &f.dir.join("wal"), f.id, limits, 5)?;
    let out = f.dir.join("checkout");
    manifest.restore_new(&store, &out)?;
    let x = fs::symlink_metadata(out.join("old"))?;
    let y = fs::symlink_metadata(out.join("sym2"))?;
    assert!(x.file_type().is_symlink());
    assert_eq!((x.dev(), x.ino(), x.nlink()), (y.dev(), y.ino(), 2));
    assert_eq!(fs::read_link(out.join("old"))?.as_os_str().as_bytes(), target);
    assert_eq!(fs::read(out.join("new"))?, b"lower");
    Ok(())
}

#[test]
fn symlink_records_require_canonical_target_and_exact_rename_types() -> io::Result<()> {
    use redo::{BindingOp, RenameKind, RenameKinds};
    let f = Fixture::new();
    let mut v = f.open(false, WalLimits { max_record_bytes: 80, ..WalLimits::default() })?;
    let log = f.dir.join("wal/wal.log");
    let clean = fs::read(&log)?;
    for (s, code) in [(Vec::new(),22), (vec![0],22), (vec![1;4096],36), (vec![1;48],22)] {
        assert_eq!(v.symlink(&s, b"s").unwrap_err().raw_os_error(), Some(code));
    }
    assert_eq!(clean, fs::read(&log)?);
    let target = vec![0xff; 46];
    let sym = v.next_ino;
    v.symlink(&target, b"s")?; // Exactly 80 bytes.
    assert_eq!(v.readlink(b"s")?, target);
    let regular = v.resolve(b"a")?;
    let create_body = |ino, parent, target: &[u8]| Edit::Symlink {
        ino, parent, target, name: b"s", now: -1,
    }.encode();
    for bad in [create_body(0, ROOT, b"x"), create_body(sym, 0, b"x"),
        create_body(sym, ROOT, b""), create_body(sym, ROOT, &[0]), create_body(sym, ROOT, &vec![1;4096])]
    {
        assert!(redo::decode(&bad).is_err());
    }
    let good = create_body(sym, ROOT, &target);
    assert_eq!(&good[..5], b"JED1\x09");
    assert_eq!(good.len(), 80);
    assert!(redo::decode(&good[..79]).is_err());
    assert!(redo::decode(&[good.as_slice(), &[0]].concat()).is_err());
    assert!(v.replay_edit(&good).is_err()); // inode already exists, name no longer vacant
    let plan = namespace::RenamePlan { ino: sym, source: b"s", from: ROOT, to: ROOT,
        dest: b"a", victim: Some(regular), flags: 0 };
    let kinds = RenameKinds { source: RenameKind::Symlink, victim: Some(RenameKind::Regular) };
    let body = Edit::Rename { plan, kinds: Some(kinds), detach_ns: Some(-7), move_ns: 3 }.encode();
    assert_eq!((body.len(), body[4], &body[38..40]), (62, 11, &b"\x02\x01"[..]));
    for codes in [[0,1], [3,1], [1,1], [2,0]] {
        let mut bad = body.clone();
        bad[38..40].copy_from_slice(&codes);
        assert!(redo::decode(&bad).is_err());
    }
    let old = Edit::Rename { plan, kinds: None, detach_ns: Some(-7), move_ns: 3 }.encode();
    let mut swapped = body.clone();
    swapped[38..40].copy_from_slice(&[1,2]);
    for bad in [old, swapped,
        Edit::Binding { op: BindingOp::Unlink, ino: sym, parent: ROOT, now: 0, name: b"s" }.encode(),
        Edit::Binding { op: BindingOp::UnlinkSymlink, ino: regular, parent: ROOT, now: 0, name: b"a" }.encode()] {
        assert!(v.replay_edit(&bad).is_err());
    }
    assert_eq!(v.journal_status().unwrap().0.last_seq, 1);
    assert_eq!(v.resolve(b"s")?, sym);
    assert_eq!(v.resolve(b"a")?, regular);
    Ok(())
}

fn store_contents(store: &Store) -> io::Result<std::collections::BTreeMap<std::ffi::OsString, Vec<u8>>> {
    fs::read_dir(store.object_directory())?.map(|entry| {
        let entry = entry?;
        Ok((entry.file_name(), fs::read(entry.path())?))
    }).collect()
}

#[test]
fn journal_check_counts_aliases_and_sparse_data_after_pruning_without_storing_a_snapshot() -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    const SPARSE_SIZE: u64 = (1 << 30) + 1;
    let mut fixture = Fixture::new();
    let store = Store::open(fixture.dir.join("store"))?;
    let base_dir = fixture.dir.join("base");
    fs::write(base_dir.join("equal"), b"lower")?;
    symlink("../never-follow", base_dir.join("sym"))?;
    fs::hard_link(base_dir.join("sym"), base_dir.join("sym2"))?;
    fixture.id.base = Manifest::capture(&store, &base_dir)?.store(&store)?;
    let limits = WalLimits::default();
    let mut live = fixture.open(false, limits)?;
    live.mkdir(b"dir", 0o700)?;
    live.create(b"dir/sparse", 0o640, 2)?;
    let sparse = live.resolve(b"dir/sparse")?;
    live.truncate_ino(sparse, SPARSE_SIZE)?;
    live.link(b"dir/sparse", b"sparse-alias")?;
    let orphan = live.create(b"removed", 0o600, 2)?;
    live.unlink(b"removed")?;
    live.write(orphan, 0, b"orphan replay data")?;
    let sealed = live.journal_status().unwrap().0;
    drop(live);

    let journal = fixture.dir.join("wal");
    let log = journal.join("wal.log");
    OpenOptions::new().append(true).open(&log)?.write_all(b"UWT")?;
    let before_log = fs::read(&log)?;
    let before_lock = fs::read(journal.join("wal.lock"))?;
    let upper = fixture.dir.join("fresh");
    // An untouched regular object is charged by its measured length. Reading
    // and hashing this intentionally corrupt fixture would instead fail.
    let lower = store.put(b"lower")?;
    let wrong = fixture.dir.join("wrong-bytes");
    fs::write(&wrong, b"WRONG")?;
    fs::rename(wrong, store.object_directory().join(lower.to_string()))?;
    let before_store = store_contents(&store)?;
    let (counts, receipt) = Overlay::check_journal(store.clone(), &upper, &journal, fixture.id, limits)?;
    assert_eq!(counts, JournalViewCounts {
        entries: 8, directory_entries: 1, regular_entries: 5, symlink_entries: 2,
        inodes: 6, regular_inodes: 3, symlink_inodes: 1, alias_entries: 3,
        logical_regular_bytes: SPARSE_SIZE + 10,
    });
    assert_eq!(receipt, WalSummary { tail_bytes: 3, ..sealed });
    assert_eq!(fs::read(&log)?, before_log);
    assert_eq!(fs::read(journal.join("wal.lock"))?, before_lock);
    assert_eq!(store_contents(&store)?, before_store);
    assert_eq!(fs::read_dir(&upper)?.count(), 0);
    assert_eq!(store.verify(lower).unwrap_err().kind(), io::ErrorKind::InvalidData);
    fs::remove_file(store.object_directory().join(lower.to_string()))?;
    assert_eq!(Overlay::check_journal(store, &upper, &journal, fixture.id, limits)
        .unwrap_err().kind(), io::ErrorKind::NotFound);
    assert_eq!(fs::read(&log)?, before_log);
    assert_eq!(fs::read_dir(upper)?.count(), 0);
    Ok(())
}

#[test]
fn journal_check_rejects_typed_invalid_sealed_record_that_framing_can_inspect() -> io::Result<()> {
    let f = Fixture::new();
    let limits = WalLimits::default();
    let mut live = f.open(false, limits)?;
    live.mkdir(b"first", 0o700)?;
    // This validly framed create tries to reuse an allocated inode and a live name.
    let impossible = Edit::Create {
        ino: live.resolve(b"first")?, parent: ROOT, mode: 0o600, now: 5, name: b"first",
    };
    live.journal.as_mut().unwrap().wal.append(&impossible.encode())?;
    drop(live);
    let journal = f.dir.join("wal");
    let before = fs::read(journal.join("wal.log"))?;
    let store = Store::open(f.dir.join("store"))?;
    let objects = store_contents(&store)?;
    assert_eq!(LockedWal::inspect(&journal, limits)?.last_seq, 2);
    let upper = f.dir.join("fresh");
    let error = Overlay::check_journal(store.clone(), &upper, &journal, f.id, limits).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(fs::read(journal.join("wal.log"))?, before);
    assert_eq!(fs::read_dir(upper)?.count(), 0);
    assert_eq!(store_contents(&store)?, objects);
    Ok(())
}

#[test]
fn journal_check_empty_tree_counts_only_root() -> io::Result<()> {
    let mut f = Fixture::new();
    let store = Store::open(f.dir.join("store"))?;
    f.id.base = Manifest::from_entries(0o700, Vec::new())?.store(&store)?;
    let limits = WalLimits::default();
    drop(f.open(false, limits)?);
    let (counts, summary) = Overlay::check_journal(store, &f.dir.join("fresh"),
        &f.dir.join("wal"), f.id, limits)?;
    assert_eq!(counts, JournalViewCounts { inodes: 1, ..JournalViewCounts::default() });
    assert_eq!((summary.last_seq, summary.tail_bytes), (0, 0));
    Ok(())
}
