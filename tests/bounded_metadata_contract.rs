//! Standalone public API contract. Pass a new scratch directory as the sole argument.
//! Compile against the candidate casfs_core rlib with --edition=2021 --extern casfs_core=...
use casfs_core::{
    manifest::{Entry, EntryKind, Manifest, MetadataReadLimits},
    Store,
};
use std::{env, fs, io, path::PathBuf};

fn limits(object: u64, history: u64) -> MetadataReadLimits {
    MetadataReadLimits {
        max_object_bytes: object,
        max_history_bytes: history,
    }
}

fn entry(path: &[u8], kind: EntryKind) -> Entry {
    Entry { path: path.to_vec(), kind }
}

fn main() -> io::Result<()> {
    let defaults = MetadataReadLimits::default();
    assert_eq!(defaults.max_object_bytes, 64 << 20);
    assert_eq!(defaults.max_history_bytes, 128 << 20);
    let root = PathBuf::from(env::args_os().nth(1).expect("new scratch directory"));
    fs::create_dir(&root)?;
    let local = root.join("local");
    let origin = root.join("origin");
    fs::create_dir(&local)?;
    fs::create_dir(&origin)?;
    let donor = Store::open(&origin)?;
    let leaf = donor.put(b"regular payload exists only in origin")?;
    let store = Store::open_with_origin(&local, &origin)?;
    let regular = EntryKind::Regular { mode: 0o640, id: leaf };
    let entries = vec![
        entry(b"d", EntryKind::Directory { mode: 0o710 }),
        entry(b"d/\xff", regular.clone()),
        entry(b"e", regular),
        entry(b"s", EntryKind::Symlink { mode: 0o777, target: b"../\xfe".to_vec() }),
        entry(b"\xfe", EntryKind::Alias { primary: 1 }),
    ];
    let base = Manifest::from_entries(0o750, entries.clone())?;
    let encoded = base.encode()?;
    let base_id = store.put(&encoded)?;
    let base_len = encoded.len() as u64;
    let exact = Manifest::load_bounded(&store, base_id, limits(base_len, base_len))?;
    assert_eq!(exact.manifest.root_mode(), 0o750);
    assert_eq!(exact.manifest.entries(), entries.as_slice());
    assert_eq!(exact.generations, vec![base_id]);
    assert_eq!(exact.encoded_bytes, base_len);
    for (obj, total) in [(0, base_len), (base_len, 0), (base_len - 1, base_len), (base_len, base_len - 1)] {
        assert!(Manifest::load_bounded(&store, base_id, limits(obj, total)).is_err());
    }

    // Root-mode-only deltas preserve every directory, non-UTF8 path, and alias index.
    let middle = Manifest::from_entries(0o711, entries.clone())?;
    let mid_id = middle.store_delta(&store, base_id)?;
    let tip = Manifest::from_entries(0o755, entries)?;
    let tip_id = tip.store_delta(&store, mid_id)?;
    let mid_len = fs::metadata(local.join(mid_id.to_string()))?.len();
    let tip_len = fs::metadata(local.join(tip_id.to_string()))?.len();
    let largest = base_len.max(mid_len).max(tip_len);
    let chain_len = base_len + mid_len + tip_len;
    assert!(largest < chain_len);
    let history = Manifest::load_bounded(&store, tip_id, limits(largest, chain_len))?;
    assert_eq!(history.generations, vec![tip_id, mid_id, base_id]);
    assert_eq!(history.encoded_bytes, chain_len);
    assert_eq!(history.manifest, tip);
    assert_eq!(Manifest::load(&store, tip_id)?, history.manifest);
    assert_eq!(Manifest::metadata_objects(&store, tip_id)?, history.generations);
    assert!(Manifest::load_bounded(&store, tip_id, limits(largest, chain_len - 1)).is_err());
    assert!(Manifest::load_bounded(&store, tip_id, limits(largest - 1, chain_len)).is_err());

    let mut trailing_delta = fs::read(local.join(tip_id.to_string()))?;
    trailing_delta.push(0);
    let malformed_tip = store.put(&trailing_delta)?;
    assert!(Manifest::load_bounded(&store, malformed_tip, defaults).is_err());

    // Hash-valid ordinary malformed manifests must fail eager structural validation.
    let mut trailing = encoded.clone();
    trailing.push(0);
    let mut truncated = encoded.clone();
    truncated.pop();
    let mut wrong_alias = encoded.clone();
    let offset = wrong_alias.len() - 8;
    wrong_alias[offset..].copy_from_slice(&4_u64.to_be_bytes()); // self reference
    let mut missing_parent = encoded;
    let pos = missing_parent.windows(3).position(|w| w == b"d/\xff").unwrap();
    missing_parent[pos] = b'x';
    for malformed in [trailing, truncated, wrong_alias, missing_parent] {
        let bytes = malformed.len() as u64;
        let object = store.put(&malformed)?;
        assert!(Manifest::load_bounded(&store, object, limits(bytes, bytes)).is_err());
    }
    assert!(!local.join(leaf.to_string()).exists(), "metadata access fetched a leaf");
    assert_eq!(store.fetch_stats().origin_gets, 0);
    assert_eq!(store.fetch_stats().fetched_bytes, 0);
    println!("public bounded manifest contract passed");
    Ok(())
}
