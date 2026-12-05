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
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "casfs-seed-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_casfs"))
        .args(args)
        .output()
        .unwrap()
}
fn initialize(path: &Path) -> Store {
    let out = run(&["init".as_ref(), path.as_os_str()]);
    assert!(out.status.success(), "{out:?}");
    Store::open(path.join("objects")).unwrap()
}
fn manifest(id: ObjectId, mode: u16) -> Manifest {
    Manifest::from_entries(
        0o750,
        vec![Entry {
            path: b"payload".to_vec(),
            kind: EntryKind::Regular { mode, id },
        }],
    )
    .unwrap()
}

#[test]
fn seed_retains_exact_delta_root_and_copies_metadata_only() {
    let temp = Temp::new();
    let origin = temp.0.join("origin");
    let source = initialize(&origin);
    let payload = source.put(&vec![0x93; 8192]).unwrap();
    let base = manifest(payload, 0o640).store(&source).unwrap();
    let expected = manifest(payload, 0o600);
    let generation = expected.store_delta(&source, base).unwrap();
    let destination = temp.0.join("cache");
    let digest = generation.to_string();
    let out = run(&[
        "cache-seed".as_ref(),
        origin.as_os_str(),
        digest.as_ref(),
        destination.as_os_str(),
    ]);
    assert!(out.status.success(), "{out:?}");
    let receipt = String::from_utf8(out.stdout).unwrap();
    assert!(receipt.contains("\"metadata_objects\":2"), "{receipt}");
    assert!(receipt.contains("\"payload_prefetch\":false"));
    let cache = Store::open(destination.join("objects")).unwrap();
    assert_eq!(Manifest::load(&cache, generation).unwrap(), expected);
    assert!(cache.open_verified(payload).is_err());
    let names: std::collections::HashSet<_> = fs::read_dir(destination.join("objects"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(std::ffi::OsStr::new(&base.to_string())));
    assert!(names.contains(std::ffi::OsStr::new(&digest)));
    assert_eq!(source.verify(payload).unwrap(), 8192);
    let existing = temp.0.join("existing");
    fs::create_dir(&existing).unwrap();
    let out = run(&[
        "cache-seed".as_ref(),
        origin.as_os_str(),
        digest.as_ref(),
        existing.as_os_str(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(fs::read_dir(existing).unwrap().count(), 0);
}

#[test]
fn metadata_seed_does_not_require_or_claim_payload_availability() {
    let temp = Temp::new();
    let origin = temp.0.join("origin");
    let source = initialize(&origin);
    let absent = ObjectId::of(b"payload intentionally not in the source store");
    let expected = manifest(absent, 0o644);
    let generation = expected.store(&source).unwrap();
    let destination = temp.0.join("cache");
    let digest = generation.to_string();
    let out = run(&[
        "cache-seed".as_ref(),
        origin.as_os_str(),
        digest.as_ref(),
        destination.as_os_str(),
    ]);
    assert!(out.status.success(), "{out:?}");
    let cache = Store::open(destination.join("objects")).unwrap();
    assert_eq!(Manifest::load(&cache, generation).unwrap(), expected);
    assert_eq!(
        fs::read_dir(destination.join("objects")).unwrap().count(),
        1
    );
    assert!(source.open_verified(absent).is_err());
    assert!(cache.open_verified(absent).is_err());
    assert!(fs::read_dir(&temp.0).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".casfs-cache-seed-")));
}

#[test]
fn bounded_cache_rejects_incomplete_configuration_and_overlapping_authoritative_paths() {
    let temp = Temp::new();
    let origin = temp.0.join("origin"); let source = initialize(&origin);
    let payload = source.put(b"preserved origin bytes").unwrap();
    let generation = manifest(payload, 0o640).store(&source).unwrap();
    let local = temp.0.join("local"); initialize(&local);
    let point = temp.0.join("point"); fs::create_dir(&point).unwrap();
    let upper = temp.0.join("upper"); fs::create_dir(&upper).unwrap();
    // Keep the generation spelling alive across each process invocation.
    let generation = generation.to_string();
    let base = ["mount".as_ref(), local.as_os_str(), generation.as_ref(), point.as_os_str(), upper.as_os_str(),
        "--origin-store".as_ref(), origin.as_os_str()];
    for directory in [&origin, &local, &point, &upper, &origin.join("objects")] {
        let mut args = base.to_vec();
        args.extend(["--origin-cache-dir".as_ref(), directory.as_os_str(), "--origin-cache-bytes".as_ref(), "8192".as_ref()]);
        let result = run(&args);
        assert_eq!(result.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&result.stderr).contains("must be disjoint"), "{result:?}");
    }
    for values in [["--origin-cache-bytes", "8192"], ["--origin-cache-bytes", "0"], ["--origin-cache-bytes", "12a"]] {
        let mut args = base.to_vec(); args.extend(values.iter().map(std::ffi::OsStr::new));
        assert_eq!(run(&args).status.code(), Some(2));
    }
    assert_eq!(source.get(payload).unwrap(), b"preserved origin bytes");
    assert_eq!(fs::read_dir(local.join("objects")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&point).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&upper).unwrap().count(), 0);
}
