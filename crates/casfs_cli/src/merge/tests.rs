use super::*;

fn file(path: &[u8], data: &[u8], mode: u16) -> Entry {
    Entry { path: path.to_vec(), kind: EntryKind::Regular { id: ObjectId::of(data), mode } }
}
fn dir(path: &[u8]) -> Entry { Entry { path: path.to_vec(), kind: EntryKind::Directory { mode: 0o750 } } }
fn tree(mut entries: Vec<Entry>) -> Manifest {
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Manifest::from_entries(0o750, entries).unwrap()
}
fn merged(base: &Manifest, ours: &Manifest, theirs: &Manifest) -> Manifest {
    let result = three_way(base, ours, theirs).unwrap();
    assert!(result.conflicts.is_empty(), "{:?}", result.conflicts);
    result.manifest.unwrap()
}

#[test]
fn exact_file_rename_carries_other_side_content_and_independent_mode() {
    let base = tree(vec![file(b"old\xff", b"before", 0o640)]);
    let ours = tree(vec![file(b"new\xfe", b"before", 0o600)]);
    let theirs = tree(vec![file(b"old\xff", b"after", 0o640)]);
    let expected = tree(vec![file(b"new\xfe", b"after", 0o600)]);
    assert_eq!(merged(&base, &ours, &theirs), expected);
    assert_eq!(merged(&base, &theirs, &ours), expected);
}

#[test]
fn directory_move_carries_new_children_without_losing_lexical_siblings() {
    let base = tree(vec![dir(b"a"), file(b"a/z", b"before", 0o640), file(b"a-", b"neighbor", 0o600)]);
    let ours = tree(vec![dir(b"moved"), file(b"moved/z", b"before", 0o640), file(b"a-", b"neighbor", 0o600)]);
    let theirs = tree(vec![dir(b"a"), file(b"a/z", b"after", 0o640), file(b"a/new", b"added", 0o600), file(b"a-", b"neighbor", 0o600)]);
    let result = merged(&base, &ours, &theirs);
    assert_eq!(result, tree(vec![dir(b"moved"), file(b"moved/z", b"after", 0o640),
        file(b"moved/new", b"added", 0o600), file(b"a-", b"neighbor", 0o600)]));
}

#[test]
fn distinct_same_content_inodes_are_not_linked_by_rename_detection() {
    let base = tree(vec![file(b"one", b"same", 0o600), file(b"two", b"same", 0o600)]);
    let ours = tree(vec![file(b"moved", b"same", 0o600), file(b"two", b"same", 0o600)]);
    let theirs = tree(vec![file(b"one", b"edit", 0o600), file(b"two", b"same", 0o600)]);
    let result = merged(&base, &ours, &theirs);
    assert_eq!(result, tree(vec![file(b"moved", b"edit", 0o600), file(b"two", b"same", 0o600)]));
    assert!(result.entries().iter().all(|e| matches!(e.kind, EntryKind::Regular { .. })));
}

#[test]
fn directory_move_preserves_complete_hardlink_group() {
    fn linked(prefix: &[u8], bytes: &[u8]) -> Manifest {
        let mut a = prefix.to_vec(); a.extend_from_slice(b"/a");
        let mut b = prefix.to_vec(); b.extend_from_slice(b"/b");
        tree(vec![dir(prefix), file(&a, bytes, 0o600), Entry { path: b, kind: EntryKind::Alias { primary: 1 } }])
    }
    assert_eq!(merged(&linked(b"old", b"x"), &linked(b"new", b"x"), &linked(b"old", b"y")), linked(b"new", b"y"));
}

#[test]
fn move_conflicts_are_explicit_and_never_publish_partial_trees() {
    let base = tree(vec![file(b"source", b"x", 0o600)]);
    let ours = tree(vec![file(b"left", b"x", 0o600)]);
    for (theirs, reason) in [
        (tree(vec![file(b"right", b"x", 0o600)]), "rename-rename"),
        (tree(vec![]), "rename-delete"),
        (tree(vec![file(b"source", b"y", 0o600), file(b"left", b"collision", 0o600)]), "rename-obstruction"),
    ] {
        let result = three_way(&base, &ours, &theirs).unwrap();
        assert!(result.manifest.is_none());
        assert!(result.conflicts.iter().any(|c| c.reason == reason), "{:?}", result.conflicts);
    }
}

#[test]
fn ambiguous_duplicate_moves_keep_delete_change_conflict() {
    let base = tree(vec![file(b"a", b"same", 0o600), file(b"b", b"same", 0o600)]);
    let ours = tree(vec![file(b"c", b"same", 0o600), file(b"d", b"same", 0o600)]);
    let theirs = tree(vec![file(b"a", b"changed", 0o600), file(b"b", b"same", 0o600)]);
    let result = three_way(&base, &ours, &theirs).unwrap();
    assert!(result.manifest.is_none());
    assert!(result.conflicts.iter().any(|c| c.reason == "delete-change"));
}

fn attributes(manifest: Manifest, path: &[u8], values: &[(&[u8], &[u8])]) -> Manifest {
    let mut table = manifest.xattr_table().clone();
    table.insert(path.to_vec(), values.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect());
    manifest.with_xattrs(table).unwrap()
}

#[test]
fn moved_hardlinks_merge_raw_attributes_removals_and_root_metadata() {
    let linked = |prefix: &[u8], data: &[u8]| {
        let a = [prefix, b"/a"].concat(); let b = [prefix, b"/b"].concat();
        tree(vec![dir(prefix), file(&a, data, 0o600), Entry { path: b, kind: EntryKind::Alias { primary: 1 } }])
    };
    let base = attributes(linked(b"old", b"before"), b"old/a", &[(b"user.removed", b"old")]);
    let ours = attributes(attributes(linked(b"new", b"before"), b"new/a",
        &[(b"user.\xff", b"\0\xfe")]), b"", &[(b"user.root", b"ours")]);
    let theirs = attributes(attributes(attributes(linked(b"old", b"after"), b"old/a",
        &[(b"user.removed", b"old"), (b"user.empty", b"")]), b"old", &[(b"user.dir", b"theirs")]),
        b"", &[(b"user.other", b"root")]);
    let result = merged(&base, &ours, &theirs);
    assert_eq!(result, merged(&base, &theirs, &ours));
    let expected = attributes(attributes(attributes(linked(b"new", b"after"), b"new/a",
        &[(b"user.\xff", b"\0\xfe"), (b"user.empty", b"")]), b"new", &[(b"user.dir", b"theirs")]),
        b"", &[(b"user.root", b"ours"), (b"user.other", b"root")]);
    assert_eq!(result, expected);
    assert_eq!(result.xattrs(b"new/a"), result.xattrs(b"new/b"));
    assert!(!result.xattr_table().contains_key(b"new/b".as_slice()));
    assert_eq!(Manifest::decode(&result.encode().unwrap()).unwrap(), result);
}

#[test]
fn incompatible_attribute_values_and_remove_change_conflict_without_output() {
    for path in [b"".as_slice(), b"file"] {
        let plain = tree(vec![file(b"file", b"same", 0o600)]);
        let base = attributes(plain.clone(), path, &[(b"user.key", b"base")]);
        let ours = attributes(plain.clone(), path, &[(b"user.key", b"ours")]);
        for theirs in [plain.clone(), attributes(plain, path, &[(b"user.key", b"theirs")])] {
            let result = three_way(&base, &ours, &theirs).unwrap();
            assert!(result.manifest.is_none());
            assert_eq!(result.conflicts, [Conflict { path: path.to_vec(), reason: "xattr-change" }]);
        }
    }
}
