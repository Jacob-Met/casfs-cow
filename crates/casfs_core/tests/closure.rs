use casfs_core::{
    closure::{inspect, inspect_metadata, inspect_with_limits, Limits},
    manifest::{Entry, EntryKind, Manifest},
    ObjectId, Store,
};
use std::{
    fs, io,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "casfs-closure-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
    fn store(&self) -> io::Result<Store> {
        Store::open(&self.0)
    }
    fn names(&self) -> io::Result<Vec<std::ffi::OsString>> {
        let mut v = fs::read_dir(&self.0)?
            .map(|r| r.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        v.sort();
        Ok(v)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn regular(path: &[u8], id: ObjectId) -> Entry {
    Entry {
        path: path.to_vec(),
        kind: EntryKind::Regular { mode: 0o644, id },
    }
}

#[test]
fn deleted_ancestor_content_links_and_repeated_roots_are_counted_once() -> io::Result<()> {
    let temp = Scratch::new()?;
    let store = temp.store()?;
    let old = store.put(b"old bytes")?;
    let new = store.put(b"new payload")?;
    let first = Manifest::from_entries(
        0o755,
        vec![
            regular(b"a", old),
            Entry {
                path: b"alias".to_vec(),
                kind: EntryKind::Alias { primary: 0 },
            },
            regular(b"distinct", old),
        ],
    )?
    .store(&store)?;
    let second =
        Manifest::from_entries(0o755, vec![regular(b"moved", new)])?.store_delta(&store, first)?;
    let before = temp.names()?;
    let deep = inspect(&store, &[second, first, second])?;
    assert_eq!(deep.roots, [second, first, second]);
    assert!(deep.complete && deep.data_verified && deep.issues.is_empty());
    let mut expected = [old, new];
    expected.sort();
    assert_eq!(deep.payloads, expected);
    let mut metadata = [first, second];
    metadata.sort();
    assert_eq!(deep.metadata, metadata);
    assert_eq!(deep.verified_payload_bytes, 20);
    fs::remove_file(temp.0.join(old.to_string()))?;
    let meta = inspect_metadata(&store, &[second])?;
    assert!(meta.complete && !meta.data_verified && meta.issues.is_empty());
    assert_eq!(meta.payloads, expected);
    assert_eq!(meta.verified_payload_bytes, 0);
    let missing = inspect(&store, &[second, first])?;
    assert!(!missing.complete && !missing.data_verified);
    assert_eq!(missing.issues.len(), 1);
    assert_eq!(
        (
            missing.issues[0].id,
            missing.issues[0].role,
            missing.issues[0].kind
        ),
        (old, "payload", "missing")
    );
    assert_eq!(missing.verified_payload_bytes, 11);
    assert_eq!(temp.names()?.len(), before.len() - 1);
    Ok(())
}

#[test]
fn missing_parent_and_independent_corruption_do_not_mask_good_roots_or_fetch() -> io::Result<()> {
    let remote = Scratch::new()?;
    let local = Scratch::new()?;
    let source = remote.store()?;
    let cache = Store::open_with_origin(&local.0, &remote.0)?;
    let healthy = source.put(b"known")?;
    let missing = source.put(b"origin only")?;
    let broken = source.put(b"must match")?;
    let parent = Manifest::from_entries(0o700, vec![])?.store(&source)?;
    let child = Manifest::from_entries(0o701, vec![])?.store_delta(&source, parent)?;
    let complete = Manifest::from_entries(
        0o700,
        vec![
            regular(b"a", healthy),
            regular(b"b", missing),
            regular(b"c", broken),
        ],
    )?
    .store(&source)?;
    for id in [healthy, child, complete] {
        cache.put_reader(source.open_verified(id)?)?;
    }
    fs::write(local.0.join(broken.to_string()), b"wrong hash")?;
    let before = local.names()?;
    let report = inspect(&cache, &[child, complete])?;
    assert!(!report.complete && !report.data_verified);
    assert_eq!(report.verified_payload_bytes, 5);
    assert_eq!(report.issues.len(), 3);
    for (id, role, kind) in [
        (parent, "metadata", "missing"),
        (missing, "payload", "missing"),
        (broken, "payload", "corrupt"),
    ] {
        assert!(report
            .issues
            .iter()
            .any(|i| (i.id, i.role, i.kind) == (id, role, kind)));
    }
    assert_eq!(cache.fetch_stats(), Default::default());
    assert_eq!(local.names()?, before);
    Ok(())
}

#[test]
fn shared_ancestor_and_dual_role_obey_unique_and_byte_budgets() -> io::Result<()> {
    let temp = Scratch::new()?;
    let store = temp.store()?;
    let base = Manifest::from_entries(0o700, vec![])?.store(&store)?;
    let one =
        Manifest::from_entries(0o700, vec![regular(b"a", base)])?.store_delta(&store, base)?;
    let two =
        Manifest::from_entries(0o702, vec![regular(b"b", base)])?.store_delta(&store, base)?;
    let size = |id: ObjectId| fs::metadata(temp.0.join(id.to_string())).unwrap().len();
    let mut bounds = Limits {
        max_objects: 3,
        max_metadata_bytes: size(one) + size(two) + size(base),
        max_payload_bytes: size(base),
        ..Default::default()
    };
    let result = inspect_with_limits(&store, &[one, two], true, bounds)?;
    assert!(result.complete && result.data_verified);
    assert_eq!(result.metadata.len(), 3);
    assert_eq!(result.payloads, [base]);
    assert_eq!(result.verified_payload_bytes, size(base));
    bounds.max_metadata_bytes -= 1;
    let limited = inspect_with_limits(&store, &[one, two], true, bounds)?;
    assert!(!limited.complete && limited.issues.iter().any(|i| i.kind == "limit"));
    for limit in [
        Limits {
            max_objects: 1,
            ..Default::default()
        },
        Limits {
            max_history_steps: 1,
            ..Default::default()
        },
        Limits {
            max_metadata_bytes: 0,
            ..Default::default()
        },
        Limits {
            max_payload_bytes: 0,
            ..Default::default()
        },
        Limits {
            max_roots: 0,
            ..Default::default()
        },
    ] {
        let partial = inspect_with_limits(&store, &[one], true, limit)?;
        assert!(!partial.complete && !partial.data_verified);
        assert_eq!(partial.requested_roots, 1);
        assert!(partial.issues.iter().any(|i| i.kind == "limit"));
    }
    Ok(())
}
