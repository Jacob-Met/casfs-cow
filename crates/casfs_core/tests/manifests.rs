use casfs_core::{
    manifest::{EntryKind, Manifest},
    ObjectId, Store,
};
use std::{
    ffi::OsStr,
    fs,
    io::{self, ErrorKind},
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static SERIAL: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "casfs-tree-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn fixture(root: &Path, reverse: bool) -> io::Result<()> {
    fs::create_dir(root)?;
    fs::create_dir(root.join("empty"))?;
    let (primary, alias) = if reverse { ("z", "a") } else { ("a", "z") };
    fs::write(root.join(primary), b"identical")?;
    fs::hard_link(root.join(primary), root.join(alias))?;
    fs::write(root.join(OsStr::from_bytes(b"\xff")), b"identical")?;
    symlink(OsStr::from_bytes(b"/outside/../\xfe"), root.join("s"))?;
    fs::hard_link(root.join("s"), root.join("t"))?;
    fs::set_permissions(root.join("empty"), fs::Permissions::from_mode(0o551))?;
    Ok(())
}

#[test]
fn identity_and_checkout_preserve_raw_names_and_link_classes() {
    let temp = Temp::new();
    let cas = temp.0.join("cas");
    fs::create_dir(&cas).unwrap();
    let db = Store::open(&cas).unwrap();
    let one = temp.0.join("one");
    let two = temp.0.join("two");
    fixture(&one, false).unwrap();
    fixture(&two, true).unwrap();
    let manifest = Manifest::capture(&db, &one).unwrap();
    assert_eq!(manifest, Manifest::capture(&db, two).unwrap());
    let id = manifest.store(&db).unwrap();
    let loaded = Manifest::load(&db, id).unwrap();
    let out = temp.0.join("out");
    loaded.restore_new(&db, &out).unwrap();
    assert_eq!(Manifest::capture(&db, &out).unwrap(), manifest);
    let inode = |p: &Path| fs::symlink_metadata(p).unwrap().ino();
    assert_eq!(inode(&out.join("a")), inode(&out.join("z")));
    assert_eq!(inode(&out.join("s")), inode(&out.join("t")));
    assert_ne!(
        inode(&out.join("a")),
        inode(&out.join(OsStr::from_bytes(b"\xff")))
    );
    assert_eq!(
        fs::read_link(out.join("t")).unwrap().as_os_str().as_bytes(),
        b"/outside/../\xfe"
    );
    assert_eq!(
        loaded.restore_new(&db, out).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    assert!(Manifest::capture(&db, &temp.0).is_err());
}

#[test]
fn invalid_manifests_fail_without_filesystem_effects() {
    let mut prefix = b"CASFSM\0\x01".to_vec();
    prefix.extend_from_slice(&0o755u16.to_be_bytes());
    prefix.extend_from_slice(&1u64.to_be_bytes());
    let mut valid = prefix.clone();
    valid.extend_from_slice(b"\0\0\0\x01a\x01\x01\xed");
    assert!(Manifest::decode(&valid).is_ok());
    for i in 0..valid.len() {
        assert!(Manifest::decode(&valid[..i]).is_err());
    }
    for record in [
        b"\0\0\0\x02..\x01\x01\xed".as_slice(),
        b"\0\0\0\x03x/y\x01\x01\xed",
        b"\0\0\0\x01a\x04\0\0\0\0\0\0\0\0",
        b"\0\0\0\x01a\x01\xff\xff",
        b"\0\0\0\x01a\x01\x01\xedX",
    ] {
        let bytes = [prefix.as_slice(), record].concat();
        assert!(Manifest::decode(&bytes).is_err());
    }
    let mut bad_count = prefix;
    bad_count[10..].fill(0xff);
    assert!(Manifest::decode(&bad_count).is_err());
}

#[test]
fn failed_verified_checkout_cleans_staging_and_refuses_symlink_parents() {
    let temp = Temp::new();
    let cas = temp.0.join("cas");
    fs::create_dir(&cas).unwrap();
    let db = Store::open(&cas).unwrap();
    let src = temp.0.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("z"), b"original").unwrap();
    symlink(&src, temp.0.join("alias")).unwrap();
    assert!(Manifest::capture(&db, temp.0.join("alias")).is_err());
    let manifest = Manifest::capture(&db, &src).unwrap();
    assert!(manifest
        .restore_new(&db, temp.0.join("alias/child"))
        .is_err());
    let id = ObjectId::of(b"original");
    assert!(
        matches!(manifest.entries()[0].kind, EntryKind::Regular { id: found, .. } if found == id)
    );
    fs::remove_file(cas.join(id.to_string())).unwrap();
    let out = temp.0.join("out");
    assert_eq!(
        manifest.restore_new(&db, &out).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert!(!out.exists());
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 3);
}

#[test]
fn delta_edits_name_paths_and_preserves_hardlinks_across_index_shifts() {
    use casfs_core::manifest::Entry;
    let temp = Temp::new();
    let store = Store::open(&temp.0).unwrap();
    let blob = store.put(b"immutable").unwrap();
    let file = EntryKind::Regular {
        mode: 0o640,
        id: blob,
    };
    let make = |name: &[u8], kind: EntryKind| Entry {
        path: name.to_vec(),
        kind,
    };
    let base = Manifest::from_entries(
        0o700,
        vec![
            make(b"b", file.clone()),
            make(b"d", EntryKind::Alias { primary: 0 }),
            make(b"z", file.clone()),
        ],
    )
    .unwrap();
    let base_id = base.store(&store).unwrap();
    let next = Manifest::from_entries(
        0o711,
        vec![
            make(b"a", EntryKind::Directory { mode: 0o751 }),
            make(b"b", file.clone()),
            make(b"d", EntryKind::Alias { primary: 1 }),
            make(b"z", file.clone()),
        ],
    )
    .unwrap();
    let next_id = next.store_delta(&store, base_id).unwrap();
    let encoded = store.get(next_id).unwrap();
    assert_eq!(&encoded[..8], b"CASFSD\0\x01");
    assert_eq!(u64::from_be_bytes(encoded[42..50].try_into().unwrap()), 1);
    assert_eq!(&encoded[50..], b"\0\0\0\x01a\x01\x01\xe9");
    assert_eq!(next.store_delta(&store, next_id).unwrap(), next_id);
    assert_eq!(next.store_delta(&store, base_id).unwrap(), next_id);
    assert_eq!(Manifest::load(&store, next_id).unwrap(), next);

    let renamed = Manifest::from_entries(
        0o711,
        vec![
            make(b"a", EntryKind::Directory { mode: 0o751 }),
            make(b"d", file.clone()),
            make(b"q", EntryKind::Alias { primary: 1 }),
            make(b"z", file.clone()),
        ],
    )
    .unwrap();
    let new_id = renamed.store_delta(&store, next_id).unwrap();
    assert_eq!(Manifest::load(&store, new_id).unwrap(), renamed);
    assert_eq!(Manifest::load(&store, base_id).unwrap(), base);
    assert_eq!(Manifest::load(&store, next_id).unwrap(), next);
}

#[test]
fn rejects_invalid_patch_and_limits_parent_chains_before_writing() {
    use casfs_core::manifest::Entry;
    let temp = Temp::new();
    let store = Store::open(&temp.0).unwrap();
    let tree = Manifest::from_entries(0o700, vec![]).unwrap();
    let parent = tree.store(&store).unwrap();
    let next = Manifest::from_entries(0o701, vec![]).unwrap();
    let id = next.store_delta(&store, parent).unwrap();
    let good = store.get(id).unwrap();
    for cut in [0, 8, 39, 41, 49] {
        let bad = store.put(&good[..cut]).unwrap();
        assert!(Manifest::load(&store, bad).is_err());
    }
    let mut trailing = good.clone();
    trailing.push(1);
    assert!(Manifest::load(&store, store.put(&trailing).unwrap()).is_err());
    let mut missing_delete = good.clone();
    missing_delete[49] = 1;
    missing_delete.extend_from_slice(b"\0\0\0\x01x\0");
    assert!(Manifest::load(&store, store.put(&missing_delete).unwrap()).is_err());
    let mut bad_alias = good.clone();
    bad_alias[49] = 1;
    bad_alias.extend_from_slice(b"\0\0\0\x01x\x04\0\0\0\x01y");
    assert!(Manifest::load(&store, store.put(&bad_alias).unwrap()).is_err());
    assert!(Manifest::from_entries(
        0o700,
        vec![Entry {
            path: b"bad".to_vec(),
            kind: EntryKind::Alias { primary: 9 },
        }]
    )
    .is_err());

    let mut last = parent;
    for i in 0..64 {
        let version = if i % 2 == 0 { &next } else { &tree };
        last = version.store_delta(&store, last).unwrap();
    }
    let count = fs::read_dir(&temp.0).unwrap().count();
    assert_eq!(Manifest::load(&store, last).unwrap(), tree);
    assert!(next.store_delta(&store, last).is_err());
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), count);
}

#[test]
fn bounded_local_metadata_returns_one_validated_history_without_payloads() -> io::Result<()> {
    use casfs_core::manifest::{Entry, MetadataReadLimits};
    let local = Temp::new();
    let origin = Temp::new();
    let cache = Store::open_with_origin(&local.0, &origin.0)?;
    let payload = ObjectId::of(b"intentionally absent");
    let base = Manifest::from_entries(
        0o700,
        vec![Entry {
            path: b"file".to_vec(),
            kind: EntryKind::Regular {
                mode: 0o644,
                id: payload,
            },
        }],
    )?;
    let base_id = base.store(&cache)?;
    let final_tree = Manifest::from_entries(0o711, base.entries().to_vec())?;
    let tip = final_tree.store_delta(&cache, base_id)?;
    assert_ne!(tip, base_id);
    let size = |id: ObjectId| fs::metadata(local.0.join(id.to_string())).unwrap().len();
    let total = size(tip) + size(base_id);
    let limits = MetadataReadLimits {
        max_object_bytes: size(tip).max(size(base_id)),
        max_history_bytes: total,
    };
    let loaded = Manifest::load_bounded(&cache, tip, limits)?;
    assert_eq!(loaded.manifest, final_tree);
    assert_eq!(loaded.generations, vec![tip, base_id]);
    assert_eq!(loaded.encoded_bytes, total);
    for tight in [
        MetadataReadLimits {
            max_object_bytes: limits.max_object_bytes - 1,
            ..limits
        },
        MetadataReadLimits {
            max_history_bytes: total - 1,
            ..limits
        },
    ] {
        assert_eq!(
            Manifest::load_bounded(&cache, tip, tight)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }
    fs::rename(
        local.0.join(base_id.to_string()),
        origin.0.join(base_id.to_string()),
    )?;
    assert_eq!(
        Manifest::load_bounded(&cache, tip, limits)
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(cache.fetch_stats(), Default::default());
    Ok(())
}
