use casfs_cli::{fsck, restore, Kind};
use casfs_core::{ObjectId, Store};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    io::ErrorKind,
    os::unix::{
        ffi::OsStringExt,
        fs::{symlink, MetadataExt},
    },
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        loop {
            let root = std::env::temp_dir().join(format!(
                "casfs-offline-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&root) {
                Ok(()) => return Self(root),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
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

#[test]
fn inventory_preserves_raw_names_hard_link_stats_and_all_findings() {
    let f = Fixture::new();
    let store = Store::open(&f.0).unwrap();
    let good = store.put(b"good").unwrap();
    let extra = store.put(b"extra").unwrap();
    let missing = ObjectId::of(b"gone");
    let corrupt = ObjectId::of(b"mismatch");
    let alias = OsString::from_vec(vec![0xff, b'\n']);
    fs::hard_link(f.0.join(good.to_string()), f.0.join(&alias)).unwrap();
    fs::write(f.0.join(corrupt.to_string()), b"wrong").unwrap();
    fs::write(f.0.join(".put-123-7"), b"interrupted").unwrap();
    let expected = HashSet::from([good, missing, corrupt]);
    let report = fsck(&f.0, Some(&expected)).unwrap();
    assert!(!report.is_clean());
    assert!(report.entries.windows(2).all(|w| w[0].name < w[1].name));
    let lookup = |name: OsString| report.entries.iter().find(|e| e.name == name).unwrap();
    let good_entry = lookup(good.to_string().into());
    assert_eq!(good_entry.kind, Kind::Verified);
    assert_eq!(lookup(alias.clone()).kind, Kind::Unexpected);
    assert_eq!(lookup(alias).stat, good_entry.stat);
    let stat = good_entry.stat.unwrap();
    let native = fs::symlink_metadata(f.0.join(good.to_string())).unwrap();
    assert_eq!(
        (stat.dev, stat.ino, stat.bytes, stat.blocks),
        (native.dev(), native.ino(), native.len(), native.blocks())
    );
    assert_eq!(lookup(extra.to_string().into()).kind, Kind::Surplus);
    assert_eq!(lookup(missing.to_string().into()).kind, Kind::Missing);
    assert!(lookup(missing.to_string().into()).stat.is_none());
    assert_eq!(lookup(corrupt.to_string().into()).kind, Kind::Corrupt);
    assert_eq!(lookup(".put-123-7".into()).kind, Kind::Temporary);
    assert_eq!(fs::read(f.0.join(corrupt.to_string())).unwrap(), b"wrong");
    assert_eq!(fs::read(f.0.join(".put-123-7")).unwrap(), b"interrupted");
}

#[test]
fn selective_restore_checks_paths_and_refuses_overwrite() {
    let f = Fixture::new();
    let source = f.0.join("source");
    fs::create_dir(&source).unwrap();
    let store = Store::open(&source).unwrap();
    let a = store.put(b"selected").unwrap();
    store.put(b"surplus").unwrap();
    let linked = ObjectId::of(b"outside");
    let external = f.0.join("outside");
    fs::write(&external, b"outside").unwrap();
    symlink(&external, source.join(linked.to_string())).unwrap();
    let bad = fsck(&source, None).unwrap();
    assert!(bad.entries.iter().any(|entry| entry.kind == Kind::Corrupt));
    let dest = f.0.join("dest");
    assert_eq!(
        restore(&source, &dest, None).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert!(!dest.exists());
    let expected = HashSet::from([a]);
    assert_eq!(restore(&source, &dest, Some(&expected)).unwrap(), 1);
    let copy = dest.join(a.to_string());
    assert_eq!(fs::read(&copy).unwrap(), b"selected");
    assert_eq!(fs::metadata(&copy).unwrap().mode() & 0o777, 0o400);
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 1);
    assert_eq!(
        restore(&source, &dest, Some(&expected)).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    let alias = f.0.join("alias");
    symlink(&source, &alias).unwrap();
    assert!(restore(&source, &alias.join("inside"), Some(&expected)).is_err());
    assert!(!source.join("inside").exists());
    assert!(fsck(&alias, None).is_err());
    assert_eq!(fs::read(external).unwrap(), b"outside");
}
