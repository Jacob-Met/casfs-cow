use casfs_core::{
    manifest::{Entry, EntryKind, Manifest},
    ObjectId, Store,
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_casfs"))
        .args(args)
        .output()
        .unwrap()
}
fn ok(args: &[&str]) -> Output {
    let out = run(args);
    assert!(out.status.success(), "{args:?}: {out:?}");
    out
}
fn generation(store: &Store, bytes: &[u8]) -> ObjectId {
    let id = store.put(bytes).unwrap();
    Manifest::from_entries(
        0o700,
        vec![Entry {
            path: b"file".to_vec(),
            kind: EntryKind::Regular { mode: 0o600, id },
        }],
    )
    .unwrap()
    .store(store)
    .unwrap()
}
type Inventory = BTreeMap<PathBuf, (u64, u64, u64, Option<Vec<u8>>)>;
fn inventory(path: &Path, result: &mut Inventory) {
    let metadata = fs::symlink_metadata(path).unwrap();
    let bytes = metadata.is_file().then(|| fs::read(path).unwrap());
    result.insert(
        path.into(),
        (metadata.dev(), metadata.ino(), metadata.blocks(), bytes),
    );
    if metadata.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            inventory(&entry.unwrap().path(), result);
        }
    }
}

#[test]
fn partial_doctor_scopes_keep_classifications_unknown_and_explicit_roots_first() {
    let path = std::env::temp_dir().join(format!("casfs-doctor-limits-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let temp = Temp(path);
    let root = temp.0.join("store");
    let name = root.to_str().unwrap();
    ok(&["init", name]);
    let store = Store::open(root.join("objects")).unwrap();
    let mut generations = [
        generation(&store, b"first contents"),
        generation(&store, b"second contents"),
    ];
    generations.sort();
    let first = generations[0].to_string();
    let second = generations[1].to_string();
    let absent = run(&["rollback", name, "absent", &first, &first]);
    assert_eq!(absent.status.code(), Some(1), "{absent:?}");
    assert!(String::from_utf8(absent.stdout)
        .unwrap()
        .contains("\"root\":null"));
    assert!(
        !root.join("refs").exists(),
        "a missing-ref conflict created journal state"
    );
    ok(&["publish", name, "first", "-", &first]);
    ok(&["publish", name, "second", "-", &second]);
    let mut before = Inventory::new();
    inventory(&root, &mut before);

    let full = ok(&["doctor", name]);
    assert!(String::from_utf8(full.stdout)
        .unwrap()
        .contains("\"unreferenced_objects\":0"));
    let selected = run(&["doctor", name, "--root", &second, "--max-roots", "1"]);
    assert_eq!(selected.status.code(), Some(1), "{selected:?}");
    let report = String::from_utf8(selected.stdout).unwrap();
    assert!(
        report.contains(&format!("\"roots\":[\"{second}\"]")),
        "{report}"
    );
    assert!(report.contains("\"requested_root_count\":2"), "{report}");
    assert!(report.contains("\"unreferenced_objects\":null"), "{report}");
    assert!(
        report.contains("\"missing_referenced_objects\":null"),
        "{report}"
    );
    assert!(
        report.contains("\"outside_known_closure_objects\":2"),
        "{report}"
    );

    let limited = run(&["doctor", name, "--max-objects", "1"]);
    assert_eq!(limited.status.code(), Some(1), "{limited:?}");
    let report = String::from_utf8(limited.stdout).unwrap();
    assert!(
        report.contains("\"inventory\":{\"complete\":false"),
        "{report}"
    );
    assert!(
        report.contains("\"missing_referenced_objects\":null"),
        "{report}"
    );
    assert!(report.contains("\"unreferenced_objects\":null"), "{report}");
    assert!(report.contains("\"safe_to_delete\":false"), "{report}");
    let mut after = Inventory::new();
    inventory(&root, &mut after);
    assert_eq!(
        before, after,
        "diagnosis altered object/ref contents, identity or allocation"
    );
}
