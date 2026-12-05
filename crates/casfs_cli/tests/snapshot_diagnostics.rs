use casfs_cli::diff::{diff, Difference};
use casfs_cli::refs::{inspect_refs, publish_ref, rollback_ref_checked, Publish};
use casfs_core::{
    manifest::{Entry, EntryKind, Manifest},
    ObjectId,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let path = std::env::temp_dir().join(format!(
                "casfs-diagnostics-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn file(name: &[u8], bytes: &[u8]) -> Entry {
    Entry {
        path: name.to_vec(),
        kind: EntryKind::Regular {
            mode: 0o644,
            id: ObjectId::of(bytes),
        },
    }
}
fn alias(name: &[u8], primary: usize) -> Entry {
    Entry {
        path: name.to_vec(),
        kind: EntryKind::Alias { primary },
    }
}
fn link(name: &[u8], target: &[u8]) -> Entry {
    Entry {
        path: name.to_vec(),
        kind: EntryKind::Symlink {
            mode: 0o777,
            target: target.to_vec(),
        },
    }
}
fn journal_inventory(path: &Path) -> io::Result<Vec<(std::ffi::OsString, Vec<u8>)>> {
    let mut rows = Vec::new();
    for e in fs::read_dir(path)? {
        let e = e?;
        rows.push((e.file_name(), fs::read(e.path())?));
    }
    rows.sort();
    Ok(rows)
}

#[test]
fn raw_path_classes_do_not_change_when_primary_indexes_shift() -> io::Result<()> {
    let left = Manifest::from_entries(
        0o755,
        vec![file(b"b", b"same"), alias(b"c", 0), link(b"z", b"\xff")],
    )?;
    let right = Manifest::from_entries(
        0o755,
        vec![
            file(b"a", b"same"),
            file(b"b", b"same"),
            alias(b"c", 1),
            link(b"z", b"\xff"),
        ],
    )?;
    let r = diff(&left, &right);
    assert_eq!(r.changes.len(), 1);
    assert_eq!(r.changes[0].path, b"a");
    assert_eq!(r.changes[0].kinds, [Difference::Added]);
    assert!(r.link_classes.is_empty());
    assert!(diff(&right, &right).changes.is_empty());
    Ok(())
}

#[test]
fn equal_content_distinct_inodes_and_raw_symlink_change() -> io::Result<()> {
    let left = Manifest::from_entries(
        0o755,
        vec![
            file(b"a", b"x"),
            alias(b"b", 0),
            link(b"y", b"\xff"),
            alias(b"\xff", 2),
        ],
    )?;
    let right = Manifest::from_entries(
        0o750,
        vec![
            file(b"a", b"x"),
            file(b"b", b"x"),
            link(b"y", b"\x80"),
            alias(b"\xff", 2),
        ],
    )?;
    let changes = diff(&left, &right);
    let rows: Vec<_> = changes
        .changes
        .iter()
        .map(|x| (&x.path[..], x.kinds.as_slice()))
        .collect();
    assert_eq!(
        rows,
        vec![
            (&b""[..], &[Difference::Mode][..]),
            (b"a", &[Difference::Links]),
            (b"b", &[Difference::Links]),
            (b"y", &[Difference::Target]),
            (b"\xff", &[Difference::Target])
        ]
    );
    assert_eq!(changes.link_classes.len(), 2);
    assert!(changes
        .json(ObjectId::of(b"1"), ObjectId::of(b"2"))
        .contains(r#""path_hex":"ff""#));
    Ok(())
}

#[test]
fn inspect_is_read_only_and_rollback_appends_the_same_ref_history() -> io::Result<()> {
    let f = Fixture::new();
    let a = ObjectId::of(b"a");
    let b = ObjectId::of(b"b");
    publish_ref(&f.0, "main", None, a)?;
    publish_ref(&f.0, "main", Some(a), b)?;
    let before = journal_inventory(&f.0)?;
    let diagnostics = inspect_refs(&f.0)?;
    assert!(diagnostics.is_clean());
    assert_eq!(diagnostics.refs[0].sealed, [a, b]);
    assert_eq!(diagnostics.refs[0].head, Some(b));
    assert_eq!(journal_inventory(&f.0)?, before);
    let outcome = rollback_ref_checked(&f.0, "main", b, a, |tip| {
        assert_eq!(tip, Some(b));
        Ok(())
    })?;
    assert_eq!(
        outcome,
        Publish::Published {
            previous: Some(b),
            current: a
        }
    );
    let after = inspect_refs(&f.0)?;
    assert_eq!(after.refs[0].sealed, [a, b, a]);
    assert_eq!(after.refs[0].sequence, Some(3));
    assert!(after.json().contains(r#""trailing_bytes":0"#));
    Ok(())
}

#[test]
fn inspect_legacy_mirror_and_absent_refs_without_creating_protocol_files() -> io::Result<()> {
    let f = Fixture::new();
    let path = f.0.join("no-refs");
    assert!(inspect_refs(&path)?.is_clean());
    assert!(!path.exists());
    let id = ObjectId::of(b"first");
    fs::write(f.0.join("legacy"), format!("{id}\n"))?;
    let before = journal_inventory(&f.0)?;
    let report = inspect_refs(&f.0)?;
    assert!(!report.complete);
    assert_eq!(report.refs[0].head, Some(id));
    assert_eq!(report.refs[0].issues, ["legacy_unsealed"]);
    assert!(report.refs[0].sealed.is_empty());
    assert_eq!(before, journal_inventory(&f.0)?);
    Ok(())
}

#[test]
fn source_inspection_is_independent_and_rollback_requires_its_own_history() -> io::Result<()> {
    let fixture = Fixture::new();
    let a = ObjectId::of(b"alpha");
    let b = ObjectId::of(b"beta");
    let c = ObjectId::of(b"gamma");
    publish_ref(&fixture.0, "main", None, a)?;
    publish_ref(&fixture.0, "main", Some(a), b)?;
    publish_ref(&fixture.0, "other", None, c)?;
    fs::write(fixture.0.join("legacy"), format!("{a}\n"))?;
    let all = inspect_refs(&fixture.0)?;
    assert!(!all.is_clean());
    let source = casfs_cli::refs::inspect_ref(&fixture.0, "main")?;
    assert!(source.is_clean());
    assert_eq!(source.head, Some(b));
    assert_eq!(source.sealed, [a, b]);
    let before = journal_inventory(&fixture.0)?;
    let error = rollback_ref_checked(&fixture.0, "main", b, c, |_| Ok(())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(journal_inventory(&fixture.0)?, before);
    Ok(())
}

#[test]
fn inspection_reports_only_the_lock_actually_held_by_an_active_publisher() -> io::Result<()> {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    let fixture = Fixture::new();
    let root = ObjectId::of(b"shared generation");
    publish_ref(&fixture.0, "a", None, root)?;
    publish_ref(&fixture.0, "b", None, root)?;
    let writer = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.0.join(".lock-b"))?;
    // Hold the same exclusive per-ref flock that a live publisher holds.
    assert_eq!(unsafe { flock(writer.as_raw_fd(), 2 | 4) }, 0);
    assert!(casfs_cli::refs::inspect_ref(&fixture.0, "a")?.is_clean());
    let busy = casfs_cli::refs::inspect_ref(&fixture.0, "b")?;
    assert_eq!(busy.issues, ["busy"]);
    assert!(!busy.is_clean());
    fs::write(
        fixture.0.join(".pending-author-fixture"),
        b"owned temporary evidence",
    )?;
    let report = inspect_refs(&fixture.0)?;
    assert!(!report.complete);
    assert_eq!(report.unexpected, [b".pending-author-fixture".to_vec()]);
    assert!(casfs_cli::refs::inspect_ref(&fixture.0, "a")?.is_clean());
    drop(writer);
    assert!(casfs_cli::refs::inspect_ref(&fixture.0, "b")?.is_clean());
    Ok(())
}

#[test]
fn attribute_only_diff_includes_root_and_every_hardlink_alias() -> io::Result<()> {
    let left = Manifest::from_entries(0o755, vec![file(b"a", b"same"), alias(b"b", 0)])?;
    let attrs = [(b"user.\xff".to_vec(), b"\0binary\xfe".to_vec())].into_iter().collect();
    let root = [(b"user.empty".to_vec(), Vec::new())].into_iter().collect();
    let right = left.clone().with_xattrs([(Vec::new(), root), (b"a".to_vec(), attrs)].into_iter().collect())?;
    let report = diff(&left, &right);
    assert_eq!(report.changes.iter().map(|c| c.path.as_slice()).collect::<Vec<_>>(), [b"".as_slice(), b"a", b"b"]);
    assert!(report.changes.iter().all(|c| c.kinds == [Difference::Xattrs]));
    assert!(std::sync::Arc::ptr_eq(&report.changes[1].after.as_ref().unwrap().xattrs,
        &report.changes[2].after.as_ref().unwrap().xattrs));
    let json = report.json(ObjectId::of(b"left"), ObjectId::of(b"right"));
    assert!(json.contains("\"name_hex\":\"757365722eff\""));
    assert!(json.contains(&format!("\"sha256\":\"{}\"", ObjectId::of(b"\0binary\xfe"))));
    assert!(!json.contains("binary"));
    assert!(diff(&right, &right).changes.is_empty());
    Ok(())
}
