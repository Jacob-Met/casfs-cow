use casfs_cli::replay::{compare_trees, parse_trace, replay};
use casfs_core::{ObjectId, Store};
use std::{
    fs,
    io::ErrorKind,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        loop {
            let p = std::env::temp_dir().join(format!(
                "casfs-replay-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&p) {
                Ok(()) => return Self(p),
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
fn rejects_paths_and_invalid_handle_histories_before_execution() {
    for text in [
        "ok create 2f746d70 0600",
        "ok unlink 612f2e2e2f62",
        "ok symlink 2e2e2f6f7574 6c",
        "ok rename 61 610062",
        "ok open 61 9\nok open 62 9",
        "errno:2 open 61 9\nok close 9",
        "errno:0 unlink 61",
        "ok create 61 04777",
        "ok write 0 16777216 00",
        "ok checkpoint ignored",
    ] {
        assert!(parse_trace(text.as_bytes()).is_err(), "accepted {text}");
    }
}

#[test]
fn replay_round_trips_aliases_and_preserves_unlinked_open_bytes() {
    let fixture = Fixture::new();
    let objects = fixture.0.join("objects");
    fs::create_dir(&objects).unwrap();
    let db = Store::open(objects).unwrap();
    let dir = fixture.0.join("run");
    let trace = parse_trace(
        &b"ok create ff 0600
ok open ff 1
ok write 1 0 616263
ok link ff 62
ok close 1
ok checkpoint
ok open 62 2
ok create 63 0600
ok open 63 3
ok write 3 0 6f6c64
ok rename ff 63
ok read 3 0 3
ok unlink 62
ok unlink 63
errno:2 open 62 9
ok ftruncate 2 5
ok read 2 0 5
ok checkpoint
ok close 3
ok close 2
"[..],
    )
    .unwrap();
    let report = replay(&db, &trace, &dir).unwrap();
    assert!(report.passed, "{:?}", report.mismatch);
    let json = report.to_json();
    assert!(json.contains(&ObjectId::of(b"old").to_string()));
    assert!(json.contains(&ObjectId::of(b"abc\0\0").to_string()));
    assert!(json.contains("\"expected_errno\":2,\"native\":{\"errno\":2}"));
    let retry = replay(&db, &trace, &dir);
    assert_eq!(retry.err().unwrap().kind(), ErrorKind::AlreadyExists);
}

#[test]
fn same_runner_falsifies_incorrect_errno_and_records_both_raw_results() {
    let fixture = Fixture::new();
    let objects = fixture.0.join("objects");
    fs::create_dir(&objects).unwrap();
    let db = Store::open(objects).unwrap();
    let trace = parse_trace(&b"errno:17 unlink 78\n"[..]).unwrap();
    let report = replay(&db, &trace, &fixture.0.join("run")).unwrap();
    assert!(!report.passed);
    assert!(report
        .to_json()
        .contains("\"expected_errno\":17,\"native\":{\"errno\":2},\"candidate\":{\"errno\":2}"));
}

#[test]
fn checkpoint_oracle_rejects_equal_bytes_and_link_counts_with_wrong_alias_partition() {
    let fixture = Fixture::new();
    let reference = fixture.0.join("reference");
    let candidate = fixture.0.join("candidate");
    for dir in [&reference, &candidate] {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("a"), b"equal bytes").unwrap();
        fs::write(dir.join("b"), b"equal bytes").unwrap();
        fs::hard_link(dir.join("a"), dir.join("c")).unwrap();
        fs::hard_link(dir.join("b"), dir.join("d")).unwrap();
    }
    assert_eq!(compare_trees(&reference, &candidate).unwrap(), None);
    fs::rename(candidate.join("c"), candidate.join("swap")).unwrap();
    fs::rename(candidate.join("d"), candidate.join("c")).unwrap();
    fs::rename(candidate.join("swap"), candidate.join("d")).unwrap();
    assert!(compare_trees(&reference, &candidate)
        .unwrap()
        .unwrap()
        .contains("alias identity"));
}
