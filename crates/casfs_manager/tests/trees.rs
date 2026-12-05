use std::{
    ffi::OsString,
    fs,
    os::unix::{
        ffi::OsStringExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
struct Temp(PathBuf);
static N: AtomicU64 = AtomicU64::new(0);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "casfs-tree-cli-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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
fn digest(out: Output) -> String {
    let s = String::from_utf8(out.stdout).unwrap();
    let id = s.trim();
    assert_eq!(id.len(), 64);
    id.into()
}
fn fixture(root: &Path, reverse: bool) {
    fs::create_dir(root).unwrap();
    for name in if reverse { ["b", "a"] } else { ["a", "b"] } {
        let p = root.join(name);
        fs::write(&p, b"equal bytes, independent primaries").unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o640)).unwrap();
    }
    fs::hard_link(root.join("a"), root.join("alias")).unwrap();
    fs::create_dir(root.join("empty")).unwrap();
    fs::set_permissions(root.join("empty"), fs::Permissions::from_mode(0o711)).unwrap();
    std::os::unix::fs::symlink("a", root.join("link")).unwrap();
    let raw = root.join(OsString::from_vec(vec![b'x', 255]));
    fs::write(&raw, [0, 255, 42]).unwrap();
    fs::set_permissions(raw, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o750)).unwrap();
}

#[test]
fn deterministic_off_process_roundtrip_preserves_metadata_and_aliases() {
    let t = Temp::new();
    let store = t.0.join("store");
    let first = t.0.join("first");
    let second = t.0.join("second");
    ok(&["init", path(&store)]);
    fixture(&first, false);
    fixture(&second, true);
    let one = digest(ok(&["snapshot", path(&store), path(&first)]));
    let two = digest(ok(&["snapshot", path(&store), path(&second)]));
    assert_eq!(
        one, two,
        "walk order and actual inode numbers must not affect encoding"
    );
    let restored = t.0.join("restored");
    ok(&["checkout", path(&store), &one, path(&restored)]);
    assert_eq!(fs::metadata(&restored).unwrap().mode() & 0o7777, 0o750);
    assert_eq!(
        fs::metadata(restored.join("empty")).unwrap().mode() & 0o7777,
        0o711
    );
    assert_eq!(
        fs::metadata(restored.join("a")).unwrap().mode() & 0o7777,
        0o640
    );
    let a = fs::metadata(restored.join("a")).unwrap();
    let alias = fs::metadata(restored.join("alias")).unwrap();
    let b = fs::metadata(restored.join("b")).unwrap();
    assert_eq!(a.ino(), alias.ino());
    assert_ne!(a.ino(), b.ino());
    assert_eq!(a.nlink(), 2);
    assert_eq!(
        fs::read_link(restored.join("link")).unwrap(),
        Path::new("a")
    );
    let raw = restored.join(OsString::from_vec(vec![b'x', 255]));
    assert_eq!(fs::read(raw).unwrap(), [0, 255, 42]);
    let inspect = String::from_utf8(ok(&["inspect", path(&store), &one]).stdout).unwrap();
    assert!(inspect.contains("\"path_hex\":\"78ff\""));
    assert!(inspect.contains("\"kind\":\"alias\""));
    fs::write(restored.join("a"), b"changed through the new inode").unwrap();
    assert_eq!(
        fs::read(restored.join("alias")).unwrap(),
        b"changed through the new inode"
    );
    assert_eq!(
        fs::read(first.join("a")).unwrap(),
        b"equal bytes, independent primaries"
    );
    assert_eq!(
        fs::read(restored.join("b")).unwrap(),
        b"equal bytes, independent primaries"
    );
    assert!(!run(&["checkout", path(&store), &one, path(&restored)])
        .status
        .success());
}

#[test]
fn mode_and_hardlink_changes_change_the_tree_identity() {
    let t = Temp::new();
    let store = t.0.join("store");
    let root = t.0.join("source");
    ok(&["init", path(&store)]);
    fixture(&root, false);
    let initial = digest(ok(&["snapshot", path(&store), path(&root)]));
    fs::set_permissions(root.join("b"), fs::Permissions::from_mode(0o600)).unwrap();
    let mode = digest(ok(&["snapshot", path(&store), path(&root)]));
    assert_ne!(initial, mode);
    fs::set_permissions(root.join("b"), fs::Permissions::from_mode(0o640)).unwrap();
    fs::remove_file(root.join("alias")).unwrap();
    fs::copy(root.join("a"), root.join("alias")).unwrap();
    let copied = digest(ok(&["snapshot", path(&store), path(&root)]));
    assert_ne!(initial, copied);
}

#[test]
fn invalid_manifests_and_overlapping_paths_do_not_publish_output() {
    let t = Temp::new();
    let store = t.0.join("store");
    ok(&["init", path(&store)]);
    let blob = t.0.join("not-a-tree");
    fs::write(&blob, b"plain data is not a tree manifest").unwrap();
    let id = digest(ok(&["put", path(&store), path(&blob)]));
    let out = t.0.join("out");
    assert!(!run(&["checkout", path(&store), &id, path(&out)])
        .status
        .success());
    assert!(!out.exists());
    assert!(!run(&["snapshot", path(&store), path(&t.0)])
        .status
        .success());
    assert!(
        !run(&["snapshot", path(&store), path(&store.join("objects"))])
            .status
            .success()
    );
    let forbidden = store.join("unexpected");
    assert!(!run(&["checkout", path(&store), &id, path(&forbidden)])
        .status
        .success());
    assert!(!forbidden.exists());
}
