use super::*;
use std::fs;

struct Fixture(Store);

impl Fixture {
    fn new() -> Self {
        let seq = crate::TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("casfs-paged-{}-{seq}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(Store::open(path).unwrap())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0.root).unwrap();
    }
}

fn name(i: usize) -> Vec<u8> {
    let mut result = format!("{i:08}").into_bytes();
    result.push(0xfe);
    result
}

fn file(i: usize) -> PagedEntry {
    PagedEntry {
        name: name(i),
        mode: 0o640,
        kind: PagedKind::File {
            object: ObjectId([7; 32]),
            len: 43,
        },
    }
}

#[test]
fn index_rollover_and_right_tail_are_canonical() {
    let f = Fixture::new();
    for (count, level) in [
        (0, 0),
        (1, 0),
        (128, 0),
        (129, 1),
        (8192, 1),
        (8193, 2),
        (16257, 2),
    ] {
        let dir = store_directory(&f.0, (0..count).map(|i| Ok(file(i)))).unwrap();
        assert_eq!(dir.level(), level, "{count}");
        let root = store_root(&f.0, 0o751, &dir).unwrap();
        let tree = PagedTree::open_local(&f.0, root, PageReadLimits::default()).unwrap();
        assert_eq!(tree.root(), &dir);
        assert_eq!(
            tree.open_receipt(),
            PageReceipt {
                objects: 1,
                encoded_bytes: 59
            }
        );
        let mut cursor = None;
        let mut i = 0;
        loop {
            let page = tree
                .read_dir_after(&dir, cursor.as_deref(), NonZeroUsize::new(93).unwrap())
                .unwrap();
            assert_eq!(page.receipt.objects, u64::from(level) + 1);
            for entry in page.value.entries {
                assert_eq!(entry, file(i));
                i += 1;
            }
            if page.value.eof {
                break;
            }
            assert!(page.value.last_name.is_some());
            cursor = page.value.last_name;
        }
        assert_eq!(i, count);
    }
}

#[test]
fn descriptor_and_per_operation_limits_are_independent() {
    let f = Fixture::new();
    let dir = store_directory(&f.0, (0..129).map(|i| Ok(file(i)))).unwrap();
    let root = store_root(&f.0, 0o755, &dir).unwrap();
    let open = |limits| PagedTree::open_local(&f.0, root, limits);
    assert!(open(PageReadLimits {
        max_objects: 1,
        max_bytes: 58
    })
    .is_err());
    let tree = open(PageReadLimits::default()).unwrap();
    let found = tree.lookup(&dir, &name(128)).unwrap();
    assert_eq!(found.value, Some(file(128)));
    assert_eq!(found.receipt.objects, 2);
    for (objects, bytes, ok) in [
        (1, found.receipt.encoded_bytes, false),
        (2, found.receipt.encoded_bytes - 1, false),
        (2, found.receipt.encoded_bytes, true),
    ] {
        let tree = open(PageReadLimits {
            max_objects: objects,
            max_bytes: bytes,
        })
        .unwrap();
        assert_eq!(tree.lookup(&dir, &name(128)).is_ok(), ok);
    }
    fs::remove_file(f.0.path(dir.top())).unwrap();
    let tree = open(PageReadLimits::default()).unwrap();
    assert_eq!(
        tree.lookup(&dir, b"unseen").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn rejects_duplicate_and_out_of_order_input_across_leaf_boundary() {
    let f = Fixture::new();
    for bad in [0, 127] {
        let rows = (0..128).chain(std::iter::once(bad)).map(|i| Ok(file(i)));
        assert_eq!(
            store_directory(&f.0, rows).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn rank_and_ordinal_agree_at_leaf_and_index_boundaries() {
    let f = Fixture::new();
    let n = 8195;
    let dir = store_directory(&f.0, (0..n).map(|i| Ok(file(i)))).unwrap();
    let root = store_root(&f.0, 0o751, &dir).unwrap();
    let tree = PagedTree::open_local(&f.0, root, PageReadLimits::default()).unwrap();
    let limit = NonZeroUsize::new(3).unwrap();
    for i in [8194, 8192, 8191, 8189, 128, 127, 126, 2, 0] {
        let ranked = tree.lookup_ranked(&dir, &name(i)).unwrap();
        assert_eq!(ranked.value, Some((i as u64, file(i))));
        let result = tree.read_dir_at(&dir, i as u64, limit).unwrap();
        assert_eq!(ranked.receipt, result.receipt);
        assert_eq!(result.receipt.objects, 3);
        let end = n.min(i + limit.get()).min((i / 128 + 1) * 128);
        assert_eq!(result.value.entries, (i..end).map(file).collect::<Vec<_>>());
        assert_eq!(result.value.eof, end == n);
        assert_eq!(result.value.last_name, Some(name(end - 1)));
    }
    for start in [n as u64, n as u64 + 1, u64::MAX] {
        let batch = tree.read_dir_at(&dir, start, limit).unwrap();
        assert!(
            batch.value.eof && batch.value.entries.is_empty() && batch.value.last_name.is_none()
        );
        assert_eq!(batch.receipt.objects, 1);
    }
    let absent = tree.lookup_ranked(&dir, b"x").unwrap();
    assert!(absent.value.is_none());
    assert_eq!(absent.receipt.objects, 1);
}

#[test]
fn ordinal_requires_its_referenced_leaf_and_obeys_exact_byte_budget() {
    let f = Fixture::new();
    let first_leaf = store_directory(&f.0, (0..128).map(|i| Ok(file(i)))).unwrap();
    let dir = store_directory(&f.0, (0..129).map(|i| Ok(file(i)))).unwrap();
    let root = store_root(&f.0, 0o751, &dir).unwrap();
    fs::remove_file(f.0.path(first_leaf.top())).unwrap();
    let limit = NonZeroUsize::new(128).unwrap();
    let tree = PagedTree::open_local(&f.0, root, PageReadLimits::default()).unwrap();
    assert_eq!(
        tree.read_dir_at(&dir, 127, limit).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let actual = tree.read_dir_at(&dir, 128, limit).unwrap();
    for (objects, bytes, ok) in [
        (2, actual.receipt.encoded_bytes, true),
        (2, actual.receipt.encoded_bytes - 1, false),
        (1, actual.receipt.encoded_bytes, false),
    ] {
        let tree = PagedTree::open_local(
            &f.0,
            root,
            PageReadLimits {
                max_objects: objects,
                max_bytes: bytes,
            },
        )
        .unwrap();
        assert_eq!(tree.read_dir_at(&dir, 128, limit).is_ok(), ok);
        assert_eq!(tree.lookup_ranked(&dir, &name(128)).is_ok(), ok);
    }
}

#[test]
fn requested_data_uses_exact_length_digest_and_retains_the_verified_inode() {
    use std::io::Read;
    let f = Fixture::new();
    let dir = store_directory(&f.0, std::iter::empty()).unwrap();
    let root = store_root(&f.0, 0o755, &dir).unwrap();
    let tree = PagedTree::open_local(
        &f.0,
        root,
        PageReadLimits {
            max_objects: 1,
            max_bytes: 59,
        },
    )
    .unwrap();
    let id = f.0.put(b"data").unwrap();
    assert_eq!(
        tree.open_file(id, 3).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        tree.open_file(id, u64::MAX).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut fd = tree.open_file(id, 4).unwrap();
    fs::remove_file(f.0.path(id)).unwrap();
    assert_eq!(
        tree.open_file(id, 4).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    fs::write(f.0.path(id), b"fake").unwrap();
    assert_eq!(
        tree.open_file(id, 4).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut data = Vec::new();
    fd.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"data");
    let raw = [b'/', 0xff];
    let target = f.0.put(&raw).unwrap();
    assert_eq!(tree.read_symlink(target, 2).unwrap(), raw);
    for len in [0, 1, 3, 4096] {
        assert_eq!(
            tree.read_symlink(target, len).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    let nul = f.0.put(&[0x61, 0]).unwrap();
    assert_eq!(
        tree.read_symlink(nul, 2).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        tree.read_symlink(id, 4).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn retention_authenticates_shared_children_once_and_keeps_both_object_roles() -> io::Result<()> {
    let f = Fixture::new();
    let raw = b"../opaque";
    let target = f.0.put(raw)?;
    let child = store_directory(&f.0, [
        Ok(PagedEntry { name: b"file".to_vec(), mode: 0o600,
            kind: PagedKind::File { object: target, len: raw.len() as u64 } }),
        Ok(PagedEntry { name: b"link".to_vec(), mode: 0o777,
            kind: PagedKind::Symlink { object: target, len: raw.len() as u16 } }),
    ])?;
    let entry = |name: u8, dir: DirRef| Ok(PagedEntry {
        name: vec![name], mode: 0o700, kind: PagedKind::Directory(dir),
    });
    let top = store_directory(&f.0, [entry(b'a', child.clone()), entry(b'b', child.clone())])?;
    let root = store_root(&f.0, 0o750, &top)?;
    let mut expected = vec![root, top.top(), child.top(), target];
    expected.sort_unstable();
    let size: u64 = expected.iter().map(|id| fs::metadata(f.0.path(*id)).unwrap().len()).sum();
    assert_eq!(retained_objects(&f.0, root, 4, size)?, (expected, vec![target]));
    assert!(retained_objects(&f.0, root, 3, size).is_err());
    assert!(retained_objects(&f.0, root, 4, size-1).is_err());

    // LIFO traversal visits b's valid declaration before a's false count.
    // A simple visited-ID shortcut would incorrectly accept the latter.
    let mut wrong = child.clone();
    wrong.direct_subdirs = 1;
    let bad = store_directory(&f.0, [entry(b'a', wrong), entry(b'b', child)])?;
    let root = store_root(&f.0, 0o750, &bad)?;
    assert!(retained_objects(&f.0, root, 16, 4096).is_err());
    Ok(())
}

#[test]
fn retention_rejects_invalid_symlink_bytes_without_following_a_target() -> io::Result<()> {
    let f = Fixture::new();
    let object = f.0.put(b"a\0b")?;
    let dir = store_directory(&f.0, [Ok(PagedEntry { name: b"s".to_vec(), mode: 0o777,
        kind: PagedKind::Symlink { len: 3, object } })])?;
    let root = store_root(&f.0, 0o755, &dir)?;
    assert!(retained_objects(&f.0, root, 3, 4096).is_err());
    Ok(())
}
