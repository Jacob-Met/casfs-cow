use casfs_core::{
    manifest::{Entry, EntryKind, Manifest},
    ObjectId, Store,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    store: PathBuf,
    generation: String,
    data: ObjectId,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "casfs-recovery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let store = root.join("store");
        ok(&["init", path(&store)]);
        let objects = Store::open(store.join("objects")).unwrap();
        let data = objects.put(b"recovery payload").unwrap();
        let generation = Manifest::from_entries(
            0o700,
            vec![
                Entry {
                    path: b"a".to_vec(),
                    kind: EntryKind::Regular {
                        mode: 0o640,
                        id: data,
                    },
                },
                Entry {
                    path: b"alias".to_vec(),
                    kind: EntryKind::Alias { primary: 0 },
                },
                Entry {
                    path: b"equal".to_vec(),
                    kind: EntryKind::Regular {
                        mode: 0o600,
                        id: data,
                    },
                },
            ],
        )
        .unwrap()
        .store(&objects)
        .unwrap()
        .to_string();
        Self {
            root,
            store,
            generation,
            data,
        }
    }
    fn publish(&self) {
        ok(&["publish", path(&self.store), "work", "-", &self.generation]);
    }
    fn recover(&self) -> Output {
        run(&["recover", path(&self.store), "work"])
    }
    fn journal(&self) -> PathBuf {
        self.store.join("refs/.journal-work")
    }
    fn mirror(&self) -> PathBuf {
        self.store.join("refs/work")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn path(p: &Path) -> &str {
    p.to_str().unwrap()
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

#[test]
fn missing_name_recovery_is_explicit_and_does_not_initialize_refs() {
    let f = Fixture::new();
    let out = f.recover();
    assert_eq!(out.status.code(), Some(1));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"root\":null"));
    assert!(json.contains("\"verified_objects\":0"));
    assert!(!f.store.join("refs").exists());
}

#[test]
fn sealed_generation_repairs_missing_or_malformed_mirror_and_reopens_tree() {
    let f = Fixture::new();
    f.publish();
    for malformed in [false, true] {
        if malformed {
            fs::write(f.mirror(), b"torn mirror").unwrap();
        } else {
            fs::remove_file(f.mirror()).unwrap();
        }
        let out = f.recover();
        assert!(out.status.success(), "{out:?}");
        let json = String::from_utf8(out.stdout).unwrap();
        assert!(json.contains(&format!("\"root\":\"{}\"", f.generation)));
        assert!(json.contains("\"repaired\":true"));
        assert!(json.contains("\"verified_objects\":1"));
        assert!(json.contains("\"verified_bytes\":16"));
        assert_eq!(
            fs::read_to_string(f.mirror()).unwrap(),
            format!("{}\n", f.generation)
        );
        let again = f.recover();
        assert!(again.status.success());
        assert!(String::from_utf8(again.stdout)
            .unwrap()
            .contains("\"repaired\":false"));
    }
    let out = f.root.join("reopened");
    ok(&["checkout", path(&f.store), &f.generation, path(&out)]);
    assert_eq!(fs::read(out.join("a")).unwrap(), b"recovery payload");
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        fs::metadata(out.join("a")).unwrap().ino(),
        fs::metadata(out.join("alias")).unwrap().ino()
    );
    assert_ne!(
        fs::metadata(out.join("a")).unwrap().ino(),
        fs::metadata(out.join("equal")).unwrap().ino()
    );
}

#[test]
fn missing_data_fails_before_repair_or_tail_truncation() {
    let f = Fixture::new();
    f.publish();
    fs::remove_file(f.mirror()).unwrap();
    fs::remove_file(f.store.join("objects").join(f.data.to_string())).unwrap();
    let mut journal = fs::read(f.journal()).unwrap();
    journal.extend_from_slice(b"incomplete tail");
    fs::write(f.journal(), &journal).unwrap();
    let out = f.recover();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!f.mirror().exists());
    assert_eq!(fs::read(f.journal()).unwrap(), journal);
    // Even a conflicting publication must validate the sealed current head
    // before repairing its mirror or dropping incomplete evidence.
    let objects = Store::open(f.store.join("objects")).unwrap();
    let next = Manifest::from_entries(0o700, Vec::new())
        .unwrap()
        .store(&objects)
        .unwrap()
        .to_string();
    let publish = run(&["publish", path(&f.store), "work", "-", &next]);
    assert_eq!(publish.status.code(), Some(2), "{publish:?}");
    assert!(!f.mirror().exists());
    assert_eq!(fs::read(f.journal()).unwrap(), journal);
}

#[test]
fn complete_journal_corruption_preserves_evidence_and_current_ref() {
    let f = Fixture::new();
    f.publish();
    let mut journal = fs::read(f.journal()).unwrap();
    let last = journal.len() - 1;
    journal[last] ^= 0x80;
    fs::write(f.journal(), &journal).unwrap();
    let before = fs::read(f.mirror()).unwrap();
    for _ in 0..2 {
        let out = f.recover();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(fs::read(f.journal()).unwrap(), journal);
        assert_eq!(fs::read(f.mirror()).unwrap(), before);
    }
}

#[test]
fn publish_rejects_a_valid_manifest_with_missing_regular_data() {
    let f = Fixture::new();
    fs::remove_file(f.store.join("objects").join(f.data.to_string())).unwrap();
    let out = run(&["publish", path(&f.store), "work", "-", &f.generation]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!f.mirror().exists());
    assert!(!f.journal().exists());
}

#[test]
fn legacy_reference_migrates_only_after_its_tree_is_verified() {
    let f = Fixture::new();
    fs::create_dir(f.store.join("refs")).unwrap();
    fs::write(f.mirror(), format!("{}\n", f.generation)).unwrap();
    let data_path = f.store.join("objects").join(f.data.to_string());
    let held = f.root.join("held-object");
    fs::rename(&data_path, &held).unwrap();
    assert_eq!(f.recover().status.code(), Some(2));
    assert!(!f.journal().exists());
    fs::rename(&held, &data_path).unwrap();
    let out = f.recover();
    assert!(out.status.success(), "{out:?}");
    assert!(f.journal().exists());
    let journal = fs::read(f.journal()).unwrap();
    assert!(f.recover().status.success());
    assert_eq!(fs::read(f.journal()).unwrap(), journal);
}
