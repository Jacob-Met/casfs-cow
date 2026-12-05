use casfs_cli::overlay::Overlay;
use casfs_core::{manifest::Manifest, Store};
use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self::in_dir(&std::env::temp_dir())
    }
    // Unix socket addresses have a fixed byte limit independent of PATH_MAX.
    // Keep their containing fixture short without changing process-wide TMPDIR.
    fn short() -> Self {
        Self::in_dir(Path::new("/tmp"))
    }
    fn in_dir(parent: &Path) -> Self {
        loop {
            let p = parent.join(format!(
                "casfs-overlay-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
    }
    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn bytes(view: &Overlay, h: u64) -> Vec<u8> {
    let f = view.read_fd(h).unwrap();
    let mut b = vec![0; f.metadata().unwrap().len() as usize];
    f.read_exact_at(&mut b, 0).unwrap();
    b
}

fn upper_count(upper: &Path) -> usize {
    fs::read_dir(upper.join(".casfs-data")).unwrap().count()
}

#[test]
fn borrowed_directory_visits_keep_raw_names_errors_and_detached_handles() -> io::Result<()> {
    let fixture = Fixture::new();
    let store = Store::open(fixture.dir("objects"))?;
    let manifest = Manifest::capture(&store, fixture.dir("empty"))?;
    let mut view = Overlay::new(store, &manifest, &fixture.dir("upper"))?;
    view.mkdir(b"d", 0o700)?;
    view.mkdir(b"d/\xff", 0o700)?;
    view.mkdir(b"d/a", 0o700)?;
    let directory = view.getattr(b"d", None)?.ino;
    let mut names = Vec::new();
    view.visit_dir_ino(directory, |name, child| {
        names.push((name.to_vec(), child));
        Ok(())
    })?;
    assert_eq!(
        names.iter().map(|entry| entry.0.as_slice()).collect::<Vec<_>>(),
        vec![b".".as_slice(), b"..", b"a", b"\xff"]
    );
    assert_eq!(names, view.readdir_ino(directory)?);
    let mut visited = 0;
    let error = view.visit_dir_ino(directory, |_, _| {
        visited += 1;
        if visited == 2 { Err(io::Error::from_raw_os_error(28)) } else { Ok(()) }
    }).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(28));
    assert_eq!(visited, 2);
    let handle = view.open_dir(b"d")?;
    view.rmdir(b"d/a")?;
    view.rmdir(b"d/\xff")?;
    view.rmdir(b"d")?;
    view.visit_dir_ino(directory, |_, _| panic!("detached directory has no names"))?;
    assert!(view.readdir_ino(directory)?.is_empty());
    view.release(handle)?;
    assert_eq!(
        view.visit_dir_ino(directory, |_, _| panic!("missing inode must not visit"))
            .unwrap_err().raw_os_error(), Some(116)
    );
    Ok(())
}

#[test]
fn open_handles_follow_cow_across_alias_rename_and_last_unlink() -> io::Result<()> {
    let fixture = Fixture::new();
    let source = fixture.dir("tree");
    fs::write(source.join("a"), b"same")?;
    fs::hard_link(source.join("a"), source.join("b"))?;
    fs::write(source.join("c"), b"same")?;
    let store = Store::open(fixture.dir("objects"))?;
    let manifest = Manifest::capture(&store, source)?;
    let first = fixture.dir("one");
    let second = fixture.dir("two");
    let mut a = Overlay::new(store.clone(), &manifest, &first)?;
    let mut b = Overlay::new(store.clone(), &manifest, &second)?;
    let reader = a.open(b"a", 0)?;
    let writer = a.open(b"b", 2)?;
    let victim = a.open(b"c", 2)?;
    let other = b.open(b"a", 0)?;
    assert_eq!(upper_count(&first), 0);
    assert_eq!(a.getattr(b"a", None)?.ino, a.getattr(b"b", None)?.ino);
    assert_ne!(a.getattr(b"a", None)?.ino, a.getattr(b"c", None)?.ino);
    let lower = a.read_fd(reader)?.metadata()?;
    let sibling = b.read_fd(other)?.metadata()?;
    assert_eq!((lower.dev(), lower.ino()), (sibling.dev(), sibling.ino()));
    a.write(writer, 1, b"X")?;
    assert_eq!(bytes(&a, reader), b"sXme");
    assert_eq!(bytes(&a, victim), b"same");
    assert_eq!(bytes(&b, other), b"same");
    assert_eq!(upper_count(&first), 1);
    assert_eq!(upper_count(&second), 0);
    a.rename(b"a", b"b", 0)?;
    assert_eq!(a.getattr(b"a", None)?.nlink, 2);
    a.rename(b"b", b"c", 0)?;
    assert_eq!(a.getattr(b"", Some(victim))?.nlink, 0);
    assert_eq!(bytes(&a, victim), b"same");
    a.release(victim)?;
    a.unlink(b"a")?;
    a.unlink(b"c")?;
    assert_eq!(a.getattr(b"", Some(reader))?.nlink, 0);
    a.truncate(b"", 6, Some(writer))?;
    assert_eq!(bytes(&a, reader), b"sXme\0\0");
    a.release(writer)?;
    assert_eq!(upper_count(&first), 1);
    a.release(reader)?;
    assert_eq!(upper_count(&first), 0);
    b.release(other)?;
    drop(a);
    assert_eq!(fs::read_dir(&first)?.count(), 0);
    Ok(())
}

#[test]
fn tree_moves_raw_names_flags_permissions_and_cleanup() -> io::Result<()> {
    let fixture = Fixture::new();
    let store = Store::open(fixture.dir("objects"))?;
    let m = Manifest::capture(&store, fixture.dir("empty"))?;
    let upper = fixture.dir("upper");
    let mut v = Overlay::new(store, &m, &upper)?;
    v.mkdir(b"d", 0o751)?;
    v.mkdir(b"d/sub", 0o700)?;
    assert_eq!(
        v.rename(b"d", b"d/sub/loop", 0).unwrap_err().raw_os_error(),
        Some(22)
    );
    let raw = b"d/sub/\xff";
    v.symlink(b"../\xfe", raw)?;
    assert_eq!(v.readlink(raw)?, b"../\xfe");
    v.rename(b"d", b"moved", 0)?;
    assert_eq!(v.readlink(b"moved/sub/\xff")?, b"../\xfe");
    assert_eq!(v.getattr(b"d", None).unwrap_err().raw_os_error(), Some(2));
    assert_eq!(v.rmdir(b"moved").unwrap_err().raw_os_error(), Some(39));
    v.mkdir(b"dst", 0o700)?;
    assert_eq!(
        v.rename(b"moved", b"dst", 1).unwrap_err().raw_os_error(),
        Some(17)
    );
    v.rename(b"moved", b"dst", 0)?;
    assert_eq!(v.getattr(b"dst", None)?.mode & 0o777, 0o751);
    let h = v.create(b"fresh", 0o640, 2 | 0o2000)?;
    v.write(h, 0, b"abc")?;
    v.write(h, 0, b"d")?;
    assert_eq!(bytes(&v, h), b"abcd");
    v.chmod(b"fresh", 0o640, Some(h))?;
    assert_eq!(v.getattr(b"fresh", None)?.mode & 0o777, 0o640);
    v.sync(h, false)?;
    v.release(h)?;
    let read = v.open(b"fresh", 0)?;
    assert_eq!(v.write(read, 0, b"x").unwrap_err().raw_os_error(), Some(9));
    v.release(read)?;
    drop(v);
    assert_eq!(fs::read_dir(&upper)?.count(), 0);
    Ok(())
}

#[test]
fn directory_descriptor_follows_native_rename_replace_and_rmdir() -> io::Result<()> {
    use std::{fs::File, os::unix::fs::PermissionsExt};
    let fixture = Fixture::new();
    let native = fixture.dir("native");
    let store = Store::open(fixture.dir("objects"))?;
    let m = Manifest::capture(&store, &native)?;
    let mut v = Overlay::new(store, &m, &fixture.dir("upper"))?;
    for name in ["before", "after"] {
        fs::create_dir(native.join(name))?;
        v.mkdir(name.as_bytes(), 0o700)?;
    }
    let held = File::open(native.join("before"))?;
    let replaced = File::open(native.join("after"))?;
    let h = v.open_dir(b"before")?;
    let victim = v.open_dir(b"after")?;
    fs::rename(native.join("before"), native.join("after"))?;
    v.rename(b"before", b"after", 0)?;
    assert_eq!(
        v.getattr(b"", Some(victim))?.nlink,
        replaced.metadata()?.nlink()
    );
    assert_eq!(v.getattr(b"after", None)?.ino, v.getattr(b"", Some(h))?.ino);
    fs::remove_dir(native.join("after"))?;
    v.rmdir(b"after")?;
    held.set_permissions(fs::Permissions::from_mode(0o751))?;
    v.chmod(b"", 0o751, Some(h))?;
    let actual = v.getattr(b"", Some(h))?;
    let expected = held.metadata()?;
    assert_eq!(actual.nlink, expected.nlink());
    assert_eq!(actual.mode & 0o7777, expected.mode() & 0o7777);
    v.release(victim)?;
    v.release(h)?;
    assert_eq!(v.getattr(b"", Some(h)).unwrap_err().raw_os_error(), Some(9));
    let root = v.open_dir(b"")?;
    v.release(root)?;
    Ok(())
}

#[test]
fn failed_first_mutation_keeps_lower_identity_and_upper_capacity() -> io::Result<()> {
    let fixture = Fixture::new();
    let native = fixture.dir("tree");
    fs::write(native.join("a"), vec![42; 65536])?;
    let store = Store::open(fixture.dir("objects"))?;
    let m = Manifest::capture(&store, &native)?;
    let upper = fixture.dir("upper");
    let mut v = Overlay::new(store, &m, &upper)?;
    let h = v.open(b"a", 2)?;
    let lower = v.read_fd(h)?.metadata()?;
    assert!(v.write(h, u64::MAX, b"bad-offset").is_err());
    assert_eq!(upper_count(&upper), 0);
    let retained = v.read_fd(h)?.metadata()?;
    assert_eq!(
        (retained.dev(), retained.ino(), retained.len()),
        (lower.dev(), lower.ino(), lower.len())
    );
    // Fail an O_TRUNC copy-up before any name/handle can change. The obstruction
    // is created exclusively in this disposable fault-injection fixture.
    let ino = v.getattr(b"a", None)?.ino;
    let reserved = upper.join(".casfs-data").join(format!("inode-{ino:016x}"));
    fs::write(&reserved, b"reserved")?;
    assert_eq!(
        v.open(b"a", 2 | 0o1000).unwrap_err().raw_os_error(),
        Some(17)
    );
    assert_eq!(v.read_fd(h)?.metadata()?.len(), lower.len());
    assert_eq!(fs::read(&reserved)?, b"reserved");
    fs::remove_file(reserved)?;
    v.truncate(b"a", 0, None)?;
    assert_eq!(v.read_fd(h)?.metadata()?.len(), 0);
    v.release(h)?;
    Ok(())
}

#[test]
fn lookup_only_orphan_survives_until_last_forget_independent_of_name_reuse() -> io::Result<()> {
    let fixture = Fixture::new();
    let native = fixture.dir("tree");
    fs::write(native.join("old"), b"lower")?;
    fs::hard_link(native.join("old"), native.join("alias"))?;
    let store = Store::open(fixture.dir("objects"))?;
    let m = Manifest::capture(&store, &native)?;
    let upper = fixture.dir("upper");
    let mut v = Overlay::new(store, &m, &upper)?;
    let ino = v.lookup(1, b"old")?.ino;
    assert_eq!(v.lookup(1, b"alias")?.ino, ino);
    let h = v.open_ino(ino, 2)?;
    v.write(h, 0, b"upper")?;
    v.release(h)?;
    v.unlink(b"old")?;
    assert_eq!(v.inode_path(ino)?, b"alias");
    v.unlink(b"alias")?;
    assert_eq!(v.inode_attr(ino)?.nlink, 0);
    assert_eq!(v.inode_path(ino).unwrap_err().raw_os_error(), Some(2));
    assert_eq!(upper_count(&upper), 1);
    let new = v.create(b"old", 0o600, 2)?;
    assert_ne!(v.getattr(b"old", None)?.ino, ino);
    v.forget(ino, 1)?;
    v.chmod_ino(ino, 0o640)?;
    v.truncate_ino(ino, 3)?;
    let old = v.open_ino(ino, 0)?;
    assert_eq!(bytes(&v, old), b"upp");
    assert_eq!(bytes(&v, new), b"");
    v.forget(ino, 1)?;
    assert_eq!(v.inode_attr(ino)?.size, 3);
    v.release(old)?;
    assert_eq!(upper_count(&upper), 1);
    assert_eq!(v.inode_attr(ino).unwrap_err().raw_os_error(), Some(116));
    v.release(new)?;
    Ok(())
}

#[test]
fn inode_paths_follow_subtree_moves_and_lookup_retains_removed_symlink() -> io::Result<()> {
    let fixture = Fixture::new();
    let store = Store::open(fixture.dir("objects"))?;
    let m = Manifest::capture(&store, fixture.dir("tree"))?;
    let mut v = Overlay::new(store, &m, &fixture.dir("upper"))?;
    v.mkdir(b"d", 0o700)?;
    let d = v.lookup(1, b"d")?.ino;
    v.mkdir(b"d/sub", 0o700)?;
    let sub = v.lookup(d, b"sub")?.ino;
    v.symlink(b"../raw", b"d/sub/link")?;
    let link = v.lookup(sub, b"link")?.ino;
    v.rename(b"d", b"new", 0)?;
    assert_eq!(v.child_path(sub, b"other")?, b"new/sub/other");
    assert_eq!(
        v.child_path(sub, b"a/b").unwrap_err().raw_os_error(),
        Some(22)
    );
    assert_eq!(v.inode_path(link)?, b"new/sub/link");
    v.unlink(b"new/sub/link")?;
    assert_eq!(v.readlink_ino(link)?, b"../raw");
    v.rmdir(b"new/sub")?;
    assert_eq!(v.inode_attr(sub)?.nlink, 0);
    assert!(v.readdir_ino(sub)?.is_empty());
    assert_eq!(v.child_path(sub, b"x").unwrap_err().raw_os_error(), Some(2));
    v.forget(link, 1)?;
    v.forget(sub, 1)?;
    assert_eq!(v.readlink_ino(link).unwrap_err().raw_os_error(), Some(116));
    v.forget(d, 1)?;
    assert_eq!(v.inode_path(d)?, b"new");
    Ok(())
}

#[test]
fn frozen_snapshot_preserves_links_and_reuses_clean_content_without_touching_readers(
) -> io::Result<()> {
    use casfs_core::ObjectId;
    use std::{
        ffi::OsStr,
        io::{Seek, SeekFrom},
        os::unix::{ffi::OsStrExt, io::AsRawFd},
    };
    let fixture = Fixture::new();
    let source = fixture.dir("source");
    let objects = fixture.dir("objects");
    let upper = fixture.dir("upper");
    fs::write(source.join("lower"), b"untouched")?;
    let store = Store::open(&objects)?;
    let initial = Manifest::capture(&store, &source)?;
    let mut v = Overlay::new(store.clone(), &initial, &upper)?;
    let h = v.create(b"f", 0o640, 2)?;
    assert_eq!(v.freeze().unwrap_err().raw_os_error(), Some(16));
    assert_eq!(v.snapshot().unwrap_err().raw_os_error(), Some(16));
    v.write(h, 0, b"upper bytes")?;
    v.release(h)?;
    v.link(b"f", b"f2")?;
    let equal = v.create(b"other", 0o600, 2)?;
    v.write(equal, 0, b"upper bytes")?;
    v.release(equal)?;
    v.symlink(b"../target", b"\xff")?;
    let reader = v.open(b"f", 0)?;
    let fd = v.read_fd(reader)?.as_raw_fd();
    let mut held = v.read_fd(reader)?;
    held.seek(SeekFrom::Start(3))?;
    v.freeze()?;
    assert_eq!(v.open(b"f", 0o1000).unwrap_err().raw_os_error(), Some(16));
    assert_eq!(
        v.mkdir(b"blocked", 0o700).unwrap_err().raw_os_error(),
        Some(16)
    );
    assert_eq!(v.unlink(b"f2").unwrap_err().raw_os_error(), Some(16));
    assert_eq!(
        v.chmod(b"lower", 0o777, None).unwrap_err().raw_os_error(),
        Some(16)
    );
    assert_eq!(
        v.truncate(b"f", 1, None).unwrap_err().raw_os_error(),
        Some(16)
    );
    // Temporarily hide the lower object to prove snapshot never reopens it.
    let lower = objects.join(ObjectId::of(b"untouched").to_string());
    let hidden = fixture.0.join("hidden");
    fs::rename(&lower, &hidden)?;
    let first = v.snapshot()?;
    fs::rename(&hidden, &lower)?;
    assert_eq!(v.read_fd(reader)?.as_raw_fd(), fd);
    let mut held = v.read_fd(reader)?;
    assert_eq!(held.stream_position()?, 3);
    let out = fixture.0.join("restored");
    first.restore_new(&store, &out)?;
    assert_eq!(fs::read(out.join("f"))?, b"upper bytes");
    assert_eq!(
        fs::metadata(out.join("f"))?.ino(),
        fs::metadata(out.join("f2"))?.ino()
    );
    assert_ne!(
        fs::metadata(out.join("f"))?.ino(),
        fs::metadata(out.join("other"))?.ino()
    );
    assert_eq!(fs::metadata(out.join("f"))?.mode() & 0o777, 0o640);
    assert_eq!(
        fs::read_link(out.join(OsStr::from_bytes(b"\xff")))?,
        Path::new("../target")
    );
    v.release(reader)?;
    // Hide the upper payload too: cached IDs must avoid a read on a second export.
    let ino = v.getattr(b"f", None)?.ino;
    let payload = upper.join(".casfs-data").join(format!("inode-{ino:016x}"));
    fs::rename(&payload, &hidden)?;
    assert_eq!(v.snapshot()?, first);
    fs::rename(&hidden, &payload)?;
    v.thaw();
    let w = v.open(b"f2", 2)?;
    v.write(w, 0, b"changed")?;
    v.release(w)?;
    let after_write = v.snapshot()?;
    assert_ne!(after_write, first);
    v.truncate(b"f", 2, None)?;
    let after_truncate = v.snapshot()?;
    assert_ne!(after_truncate, after_write);
    let out = fixture.0.join("short");
    after_truncate.restore_new(&store, &out)?;
    assert_eq!(fs::read(out.join("f2"))?, b"ch");
    Ok(())
}

#[test]
fn same_length_writes_and_metadata_changes_have_live_inode_times() -> io::Result<()> {
    let fixture = Fixture::new();
    let source = fixture.dir("source");
    fs::write(source.join("f"), b"before")?;
    fs::hard_link(source.join("f"), source.join("alias"))?;
    let store = Store::open(fixture.dir("objects"))?;
    let manifest = Manifest::capture(&store, source)?;
    let upper = fixture.dir("upper");
    let mut view = Overlay::new(store, &manifest, &upper)?;
    let base = view.getattr(b"f", None)?;
    assert_eq!((base.atime_ns, base.mtime_ns, base.ctime_ns), (0, 0, 0));
    view.set_times_ino(base.ino, Some(-10), Some(37))?;
    let explicit = view.getattr(b"alias", None)?;
    assert_eq!((explicit.atime_ns, explicit.mtime_ns), (-10, 37));
    assert!(explicit.ctime_ns > 0);
    assert_eq!(upper_count(&upper), 0);
    view.chmod(b"alias", 0o600, None)?;
    assert_eq!(view.getattr(b"f", None)?.mtime_ns, 37);
    let rw = view.open(b"alias", 2)?;
    view.write(rw, 0, b"after!")?;
    let modified = view.getattr(b"f", None)?;
    assert_eq!(modified.size, base.size);
    assert!(modified.mtime_ns > 37);
    assert_eq!(modified.mtime_ns, modified.ctime_ns);
    let via_handle = view.getattr(b"", Some(rw))?;
    assert_eq!(via_handle.mtime_ns, modified.mtime_ns);
    view.set_times_ino(base.ino, None, Some(41))?;
    view.truncate(b"f", 3, None)?;
    assert!(view.getattr(b"alias", None)?.mtime_ns > 41);
    view.release(rw)?;
    // Metadata-only namespace operations touch the parent and the changed inode
    // without altering the payload modification time.
    view.mkdir(b"dir", 0o700)?;
    let parent = view.getattr(b"dir", None)?.ino;
    view.set_times_ino(parent, None, Some(43))?;
    view.set_times_ino(base.ino, None, Some(45))?;
    view.link(b"f", b"dir/moved")?;
    assert!(view.inode_attr(parent)?.mtime_ns > 43);
    assert_eq!(view.inode_attr(base.ino)?.mtime_ns, 45);
    view.set_times_ino(parent, None, Some(47))?;
    view.rename(b"dir/moved", b"outside", 0)?;
    assert!(view.inode_attr(parent)?.mtime_ns > 47);
    assert_eq!(view.getattr(b"outside", None)?.mtime_ns, 45);
    view.set_times_ino(1, None, Some(49))?;
    view.unlink(b"outside")?;
    assert!(view.inode_attr(1)?.mtime_ns > 49);
    Ok(())
}

#[test]
fn verified_replacement_keeps_private_bytes_on_failure() -> io::Result<()> {
    let fixture = Fixture::new();
    let source = fixture.dir("tree");
    fs::write(source.join("name"), b"original")?;
    let objects = fixture.dir("objects");
    let store = Store::open(&objects)?;
    let manifest = Manifest::capture(&store, source)?;
    let replacement = b"replacement!";
    let id = store.put(replacement)?;
    let object_path = objects.join(id.to_string());
    let upper = fixture.dir("upper");
    let mut overlay = Overlay::new(store, &manifest, &upper)?;
    let writer = overlay.open(b"name", 2)?;
    let reader = overlay.open(b"name", 0)?;
    let ino = overlay.getattr(b"name", None)?.ino;
    overlay.write(writer, 1, b"X")?;
    let private = fs::read_dir(upper.join(".casfs-data"))?
        .next()
        .unwrap()?
        .path();

    // A corrupt donor must not replace the live upper, even when its name
    // matches the digest of the complete incoming write.
    let saved_donor = fixture.0.join("saved-donor");
    fs::rename(&object_path, &saved_donor)?;
    fs::write(&object_path, b"bad")?;
    assert_eq!(
        overlay.write(writer, 0, replacement).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&private)?, b"oXiginal");
    assert_eq!(bytes(&overlay, reader), b"oXiginal");
    fs::rename(saved_donor, &object_path)?;

    // Simulate failure unlinking the upper. The old backing was already
    // pinned by both handles and must remain readable through the view.
    let saved = upper.join("saved");
    fs::rename(&private, &saved)?;
    fs::create_dir(&private)?;
    assert!(overlay.write(writer, 0, replacement).is_err());
    assert_eq!(bytes(&overlay, reader), b"oXiginal");
    fs::remove_dir(&private)?;
    fs::rename(saved, &private)?;

    assert_eq!(overlay.write(writer, 0, replacement)?, replacement.len());
    assert_eq!(upper_count(&upper), 0);
    assert_eq!(bytes(&overlay, reader), replacement);
    assert_eq!(overlay.getattr(b"name", None)?.ino, ino);
    let pinned = overlay.read_fd(reader)?.metadata()?;
    let donor = fs::metadata(&object_path)?;
    assert_eq!((pinned.dev(), pinned.ino()), (donor.dev(), donor.ino()));

    overlay.write(writer, 0, b"xy")?;
    assert_eq!(bytes(&overlay, reader), b"xyplacement!");
    assert_eq!(upper_count(&upper), 1);
    assert_eq!(fs::read(&object_path)?, replacement);
    Ok(())
}

#[test]
fn composed_writes_preserve_suffix_gaps_and_live_append_position() -> io::Result<()> {
    let fixture = Fixture::new();
    let source = fixture.dir("tree");
    fs::write(source.join("a"), b"abcdef")?;
    let upper = fixture.dir("upper");
    let store = Store::open(fixture.dir("objects"))?;
    let manifest = Manifest::capture(&store, source)?;
    let suffix = store.put(b"abXYef")?;
    let sparse = store.put(b"abXYef\0\0Z")?;
    let appended = store.put(b"abXYef\0\0Z!")?;
    let mut view = Overlay::new(store.clone(), &manifest, &upper)?;
    let writer = view.open(b"a", 2)?;
    let reader = view.open(b"a", 0)?;
    for (offset, chunk, flags, expected) in [
        (2, &b"XY"[..], 0, suffix),
        (8, &b"Z"[..], 0, sparse),
        (0, &b"!"[..], 0o2000, appended),
    ] {
        assert_eq!(
            view.write_with_flags(writer, offset, chunk, flags)?,
            chunk.len()
        );
        assert_eq!(upper_count(&upper), 0);
        let actual = view.read_fd(reader)?.metadata()?;
        let donor = store.open_verified(expected)?.metadata()?;
        assert_eq!((actual.dev(), actual.ino()), (donor.dev(), donor.ino()));
    }
    assert_eq!(bytes(&view, reader), b"abXYef\0\0Z!");
    Ok(())
}

#[test]
fn diagnostic_counts_include_unlinked_open_descriptions() -> io::Result<()> {
    use casfs_cli::lifecycle::OpenCounts;
    let fixture = Fixture::new();
    let source = fixture.dir("source");
    fs::write(source.join("file"), b"lower")?;
    let store = Store::open(fixture.dir("objects"))?;
    let manifest = Manifest::capture(&store, source)?;
    let mut overlay = Overlay::new(store, &manifest, &fixture.dir("upper"))?;
    let reader = overlay.open(b"file", 0)?;
    let writer = overlay.open(b"file", 2)?;
    let directory = overlay.open_dir(b"")?;
    overlay.unlink(b"file")?;
    assert_eq!(
        overlay.open_counts(),
        OpenCounts {
            read_only: 1,
            writable: 1,
            directories: 1
        }
    );
    overlay.release(writer)?;
    overlay.release(reader)?;
    overlay.release(directory)?;
    assert_eq!(overlay.open_counts(), OpenCounts::default());
    Ok(())
}

#[test]
fn upper_inspection_preserves_caller_lease_and_refuses_symlink_evidence() -> io::Result<()> {
    use casfs_cli::lifecycle::inspect_upper;
    use std::{
        fs::File,
        os::{
            fd::AsRawFd,
            unix::{fs::symlink, net::UnixListener},
        },
    };
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    let fixture = Fixture::short();
    let path = fixture.dir("upper");
    let upper = File::open(&path)?;
    // SAFETY: upper stays open throughout the probe.
    assert_eq!(unsafe { flock(upper.as_raw_fd(), 2 | 4) }, 0);
    let other = File::open(&path)?;
    let moved = fixture.0.join("moved");
    fs::rename(&path, &moved)?;
    fs::create_dir(&path)?;
    let listener = UnixListener::bind(moved.join(".casfs-control.sock"))?;
    symlink(&path, moved.join(".casfs-data"))?;
    fs::write(moved.join("keep"), b"sentinel")?;
    let evidence = inspect_upper(&upper)?;
    assert!(evidence.lock_held && evidence.control_socket);
    assert!(!evidence.payload_dir);
    assert_eq!(evidence.unexpected_entries, 2);
    // An independent exclusive attempt still conflicts with the original.
    assert_eq!(unsafe { flock(other.as_raw_fd(), 2 | 4) }, -1);
    assert_eq!(io::Error::last_os_error().kind(), ErrorKind::WouldBlock);
    drop(upper);
    assert!(!inspect_upper(&other)?.lock_held);
    assert_eq!(fs::read(moved.join("keep"))?, b"sentinel");
    drop(listener);
    fs::remove_file(moved.join(".casfs-data"))?;
    fs::create_dir(moved.join(".casfs-data"))?;
    assert!(inspect_upper(&other)?.payload_dir);
    Ok(())
}

#[test]
fn exclusive_upper_lease_is_owned_only_by_returned_description() -> io::Result<()> {
    use casfs_cli::lifecycle::{inspect_upper, try_lock_upper};
    use std::fs::File;

    let fixture = Fixture::new();
    let path = fixture.dir("upper");
    let input = File::open(&path)?;
    let other = File::open(&path)?;
    let lease = try_lock_upper(&input)?;
    drop(input);
    assert!(inspect_upper(&other)?.lock_held);
    assert_eq!(
        try_lock_upper(&other).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    // Probing our own returned lease must not convert or unlock it.
    assert!(inspect_upper(&lease)?.lock_held);
    assert_eq!(
        try_lock_upper(&lease).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    drop(lease);
    assert!(!inspect_upper(&other)?.lock_held);
    let next = try_lock_upper(&other)?;
    assert!(inspect_upper(&other)?.lock_held);
    drop(next);
    assert!(!inspect_upper(&other)?.lock_held);
    Ok(())
}

#[test]
fn dead_upper_cleanup_preflights_every_entry_and_preserves_marker() -> io::Result<()> {
    use casfs_cli::lifecycle::{
        cleanup_ephemeral, inspect_upper, preflight_ephemeral, try_lock_upper,
    };
    use std::{
        fs::File,
        os::unix::{fs::{symlink, PermissionsExt}, net::UnixListener},
    };
    let fixture = Fixture::short();
    let path = fixture.dir("upper");
    let upper = File::open(&path)?;
    let lease = try_lock_upper(&upper)?;
    let marker = path.join(".casfs-session");
    let socket = path.join(".casfs-control.sock");
    let payloads = path.join(".casfs-data");
    fs::write(&marker, b"owner-marker")?;
    fs::create_dir(&payloads)?;
    let _listener = UnixListener::bind(&socket)?;
    let payload = payloads.join("inode-0123456789abcdef");
    fs::write(&payload, b"private")?;
    let pending = payloads.join("journal-pending");
    fs::write(&pending, b"uninstalled proposal")?;
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o600))?;
    let sentinel = fixture.0.join("sentinel");
    fs::write(&sentinel, b"untouched")?;
    let unchanged = || -> io::Result<()> {
        assert_eq!(fs::read(&payload)?, b"private");
        assert_eq!(fs::read(&pending)?, b"uninstalled proposal");
        assert_eq!(fs::read(&sentinel)?, b"untouched");
        assert!(socket.exists());
        assert!(inspect_upper(&upper)?.lock_held);
        Ok(())
    };
    assert!(inspect_upper(&upper)?.session_record);
    let unexpected = path.join("other");
    fs::write(&unexpected, b"unknown")?;
    assert!(cleanup_ephemeral(&lease).is_err());
    unchanged()?;
    fs::remove_file(unexpected)?;
    for leaf in ["inode-aaaaBBBBccccdddd", "other"] {
        let entry = payloads.join(leaf);
        fs::write(&entry, b"foreign")?;
        assert!(preflight_ephemeral(&lease).is_err());
        assert!(cleanup_ephemeral(&lease).is_err());
        unchanged()?;
        fs::remove_file(entry)?;
    }
    let link = payloads.join("inode-0000000000000001");
    symlink(&sentinel, &link)?;
    assert!(cleanup_ephemeral(&lease).is_err());
    unchanged()?;
    fs::remove_file(link)?;
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o640))?;
    assert!(cleanup_ephemeral(&lease).is_err());
    unchanged()?;
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o600))?;
    let other_link = fixture.0.join("staging-hardlink");
    fs::hard_link(&pending, &other_link)?;
    assert!(preflight_ephemeral(&lease).is_err());
    unchanged()?;
    fs::remove_file(other_link)?;
    fs::write(&marker, vec![b'x'; 4097])?;
    assert!(cleanup_ephemeral(&lease).is_err());
    unchanged()?;
    fs::write(&marker, b"owner-marker")?;
    preflight_ephemeral(&lease)?;
    cleanup_ephemeral(&lease)?;
    cleanup_ephemeral(&lease)?;
    assert_eq!(fs::read_dir(&path)?.count(), 1);
    assert_eq!(fs::read(marker)?, b"owner-marker");
    assert_eq!(fs::read(sentinel)?, b"untouched");
    assert!(inspect_upper(&upper)?.lock_held);
    Ok(())
}

#[test]
fn bounded_prefix_reads_stop_before_donor_tail_and_snapshot_visible_bytes() -> io::Result<()> {
    let fixture = Fixture::new();
    let source = fixture.dir("source");
    let donor = b"first arbitrary raw bytes\xff";
    let prefix = &donor[..donor.len() - 1];
    fs::write(source.join("catalogue-entry"), donor)?;
    let store = Store::open(fixture.dir("objects"))?;
    let original = Manifest::capture(&store, &source)?;
    let upper = fixture.dir("upper");
    let mut view = Overlay::new(store.clone(), &original, &upper)?;
    let h = view.create(b"pending", 0o600, 2)?;
    view.write(h, 0, prefix)?;
    assert_eq!(upper_count(&upper), 0);
    let n = prefix.len() as u64;
    let (file, offset, count) = view.read_span(h, n - 1, 64)?;
    assert_eq!((offset, count), (n - 1, 1));
    let mut tail = [0];
    file.read_exact_at(&mut tail, offset)?;
    assert_eq!(tail[0], prefix[prefix.len() - 1]);
    assert_eq!(view.read_span(h, n, 64)?.2, 0);
    assert_eq!(view.read_span(h, u64::MAX, 64)?.2, 0);
    let id = casfs_core::ObjectId::of(prefix);
    assert_eq!(store.verify(id).unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(bytes(&view, h), prefix);
    assert_eq!(
        view.read_fd(h)?
            .write_at(b"!", 0)
            .unwrap_err()
            .raw_os_error(),
        Some(9)
    );
    let raw = view.read_fd(h)?.metadata()?;
    let stored = store.open_verified_sized(id, n)?.metadata()?;
    assert_eq!((raw.dev(), raw.ino()), (stored.dev(), stored.ino()));
    assert!(stored.blocks() > 0);
    // Separate logical inodes that request raw FDs share one physical object.
    let second = view.create(b"distinct", 0o600, 2)?;
    view.write(second, 0, prefix)?;
    assert_ne!(
        view.getattr(b"distinct", None)?.ino,
        view.getattr(b"pending", None)?.ino
    );
    assert_eq!(view.read_fd(second)?.metadata()?.ino(), stored.ino());
    view.release(second)?;
    view.link(b"pending", b"alias")?;
    view.rename(b"pending", b"published", 0)?;
    view.release(h)?;
    let snapshot = view.snapshot()?;
    assert_eq!(
        stored.ino(),
        store.open_verified_sized(id, n)?.metadata()?.ino()
    );
    assert_eq!(store.verify(id)?, n);
    let dest = fixture.0.join("restored");
    snapshot.restore_new(&store, &dest)?;
    assert_eq!(fs::read(dest.join("catalogue-entry"))?, donor);
    assert_eq!(fs::read(dest.join("published"))?, prefix);
    assert_eq!(
        fs::metadata(dest.join("alias"))?.ino(),
        fs::metadata(dest.join("published"))?.ino()
    );
    assert_eq!(upper_count(&upper), 0);
    Ok(())
}

#[test]
fn bounded_prefix_cow_never_copies_hidden_suffix_or_changes_retained_inode() -> io::Result<()> {
    let fixture = Fixture::new();
    let source = fixture.dir("source");
    fs::write(source.join("donor"), b"abc!")?;
    let store = Store::open(fixture.dir("objects"))?;
    let manifest = Manifest::capture(&store, &source)?;
    let upper = fixture.dir("upper");
    let mut view = Overlay::new(store, &manifest, &upper)?;
    let writer = view.create(b"created", 0o600, 2)?;
    view.write(writer, 0, b"abc")?;
    let reader = view.open(b"created", 0)?;
    let inode = view.getattr(b"created", None)?.ino;
    view.unlink(b"created")?;
    assert_eq!(view.getattr(b"", Some(reader))?.ino, inode);
    view.truncate(b"", 5, Some(writer))?;
    assert_eq!(bytes(&view, reader), b"abc\0\0");
    assert_eq!(upper_count(&upper), 1);
    view.truncate(b"", 0, Some(writer))?;
    view.write(writer, 0, b"abc")?;
    view.write_with_flags(writer, 100, b"!", 0o2000)?;
    assert_eq!(bytes(&view, reader), b"abc!");
    assert_eq!(upper_count(&upper), 0);
    // The in-flight kernel read owns its own donor FD across later writes.
    let (pinned, offset, count) = view.read_span(reader, 0, 4)?;
    view.write(writer, 1, b"z")?;
    assert_eq!(bytes(&view, reader), b"azc!");
    let mut previous = vec![0; count];
    pinned.read_exact_at(&mut previous, offset)?;
    assert_eq!(previous, b"abc!");
    view.release(writer)?;
    view.release(reader)?;
    assert_eq!(upper_count(&upper), 0);
    Ok(())
}

#[test]
fn reverse_binding_order_survives_singletons_and_directory_moves() -> io::Result<()> {
    let fixture = Fixture::new();
    let source = fixture.dir("tree");
    fs::create_dir(source.join("a"))?;
    fs::create_dir(source.join("b"))?;
    fs::write(source.join("b/start"), b"same inode")?;
    let store = Store::open(fixture.dir("objects"))?;
    let manifest = Manifest::capture(&store, &source)?;
    let mut view = Overlay::new(store, &manifest, &fixture.dir("upper"))?;
    let key = view.getattr(b"b/start", None)?.ino;
    let handle = view.open_ino(key, 0)?;
    assert_eq!(view.inode_path(key)?, b"b/start");

    // The lower parent inode sorts first, independent of insertion order.
    view.link(b"b/start", b"a/\xff")?;
    view.link(b"a/\xff", b"a/\xfe")?;
    assert_eq!(view.inode_path(key)?, b"a/\xfe");
    assert_eq!(view.getattr(b"a/\xff", None)?.nlink, 3);
    view.rename(b"a/\xfe", b"b/\xfe", 0)?;
    assert_eq!(view.inode_path(key)?, b"a/\xff");
    view.unlink(b"a/\xff")?;
    assert_eq!(view.inode_path(key)?, b"b/start");
    view.unlink(b"b/start")?;
    assert_eq!(view.inode_path(key)?, b"b/\xfe");
    view.rename(b"b/\xfe", b"a/\xfe", 0)?;
    view.rename(b"a", b"moved", 0)?;
    assert_eq!(view.inode_path(key)?, b"moved/\xfe");
    view.link(b"moved/\xfe", b"b/readded")?;
    assert_eq!(view.getattr(b"b/readded", None)?.ino, key);
    view.unlink(b"b/readded")?;
    view.unlink(b"moved/\xfe")?;
    assert_eq!(view.inode_path(key).unwrap_err().raw_os_error(), Some(2));
    assert_eq!(view.getattr(b"", Some(handle))?.nlink, 0);
    assert_eq!(bytes(&view, handle), b"same inode");
    view.release(handle)?;
    Ok(())
}
