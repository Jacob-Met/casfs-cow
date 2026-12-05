use casfs_cli::refs::{
    publish_ref, read_ref, recover_ref, recover_ref_checked, validate_name, Publish,
};
use casfs_core::ObjectId;
use std::{
    fs, io,
    os::unix::fs::{symlink, MetadataExt},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Barrier,
    },
};

static SERIAL: AtomicUsize = AtomicUsize::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        loop {
            let path = std::env::temp_dir().join(format!(
                "casfs-refs-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn writers_observe_exactly_one_success_and_the_same_winning_generation() -> io::Result<()> {
    let directory = Directory::new();
    let mut previous = None;
    let mut old_lock = None;
    for round in 0..3u8 {
        let barrier = Barrier::new(8);
        let outcomes = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for writer in 0..8u8 {
                let barrier = &barrier;
                let refs = &directory.0;
                workers.push(scope.spawn(move || {
                    let next = ObjectId::of(&[round, writer]);
                    barrier.wait();
                    publish_ref(refs, "main", previous, next)
                }));
            }
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .collect::<io::Result<Vec<_>>>()
        })?;
        let winner = read_ref(&directory.0, "main")?.unwrap();
        assert_eq!(
            outcomes
                .iter()
                .filter(|v| matches!(v, Publish::Published { .. }))
                .count(),
            1
        );
        for result in outcomes {
            match result {
                Publish::Published {
                    previous: parent,
                    current,
                } => {
                    assert_eq!((parent, current), (previous, winner));
                }
                Publish::Conflict { expected, current } => {
                    assert_eq!((expected, current), (previous, Some(winner)));
                }
            }
        }
        let lock = fs::metadata(directory.0.join(".lock-main"))?.ino();
        if let Some(ino) = old_lock {
            assert_eq!(ino, lock);
        }
        old_lock = Some(lock);
        assert_eq!(
            fs::read(directory.0.join("main"))?,
            format!("{winner}\n").as_bytes()
        );
        previous = Some(winner);
    }
    assert_eq!(fs::read_dir(&directory.0)?.count(), 3);
    Ok(())
}

#[test]
fn malformed_records_and_symlinks_fail_without_replacement() -> io::Result<()> {
    let directory = Directory::new();
    for name in ["", ".", "..", ".hidden", "a/b", "a\nb", "é"] {
        assert!(validate_name(name).is_err());
    }
    assert!(validate_name(&"x".repeat(129)).is_err());
    assert!(validate_name("topic.2_back-up").is_ok());
    let id = ObjectId::of(b"successor");
    let target = directory.0.join("target");
    fs::write(&target, b"malformed")?;
    symlink(&target, directory.0.join("main"))?;
    assert!(publish_ref(&directory.0, "main", None, id).is_err());
    assert!(read_ref(&directory.0, "main").is_err());
    assert!(publish_ref(&directory.0, "target", None, id).is_err());
    assert_eq!(fs::read(target)?, b"malformed");
    assert!(fs::symlink_metadata(directory.0.join("main"))?.is_symlink());
    assert_eq!(read_ref(&directory.0, "missing")?, None);
    Ok(())
}

#[test]
fn legacy_migration_and_checked_replay_preserve_invalid_evidence() -> io::Result<()> {
    use io::Write;
    let dir = Directory::new();
    let mirror = dir.0.join("main");
    let journal = dir.0.join(".journal-main");
    let base = ObjectId::of(b"legacy");
    let next = ObjectId::of(b"decided");
    fs::write(&mirror, format!("{base}\n"))?;
    let rejected = recover_ref_checked(&dir.0, "main", |_| {
        Err(io::Error::other("missing CAS blob"))
    });
    assert!(rejected.is_err());
    assert!(!journal.exists());
    let migrated = recover_ref(&dir.0, "main")?;
    assert_eq!(
        (migrated.sequence, migrated.root, migrated.repaired),
        (0, Some(base), false)
    );
    publish_ref(&dir.0, "main", Some(base), next)?;
    let clean = fs::read(&journal)?;
    assert_eq!(clean.len(), 8 + 2 * 208);
    fs::OpenOptions::new()
        .append(true)
        .open(&journal)?
        .write_all(b"partial decision")?;
    fs::write(&mirror, format!("{base}\n"))?;
    let before = fs::read(&journal)?;
    let failed = recover_ref_checked(&dir.0, "main", |head| {
        assert_eq!(head, Some(next));
        Err(io::Error::other("damaged candidate closure"))
    });
    assert!(failed.is_err());
    assert_eq!(fs::read(&journal)?, before);
    assert_eq!(read_ref(&dir.0, "main")?, Some(base));
    let repaired = recover_ref(&dir.0, "main")?;
    assert_eq!(repaired.sequence, 1);
    assert_eq!(repaired.truncated_bytes, b"partial decision".len() as u64);
    assert!(repaired.repaired);
    assert_eq!(fs::read(&journal)?, clean);
    assert_eq!(read_ref(&dir.0, "main")?, Some(next));
    let again = recover_ref(&dir.0, "main")?;
    assert_eq!((again.truncated_bytes, again.repaired), (0, false));
    Ok(())
}

#[test]
fn full_corruption_fails_closed_and_publisher_replays_before_comparison() -> io::Result<()> {
    let dir = Directory::new();
    let paths = &dir.0;
    let mirror = paths.join("main");
    let journal = paths.join(".journal-main");
    let a = ObjectId::of(b"a");
    let b = ObjectId::of(b"b");
    let c = ObjectId::of(b"c");
    publish_ref(paths, "main", None, a)?;
    publish_ref(paths, "main", Some(a), b)?;
    fs::write(&mirror, format!("{a}\n"))?;
    assert_eq!(
        publish_ref(paths, "main", Some(a), c)?,
        Publish::Conflict {
            expected: Some(a),
            current: Some(b)
        }
    );
    assert_eq!(read_ref(paths, "main")?, Some(b));
    let valid = fs::read(&journal)?;
    for pos in [0, 8, 144, valid.len() - 1] {
        let mut bad = valid.clone();
        bad[pos] ^= 1;
        fs::write(&journal, &bad)?;
        assert_eq!(
            recover_ref(paths, "main").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(publish_ref(paths, "main", Some(b), c).is_err());
        assert_eq!(fs::read(&journal)?, bad);
        assert_eq!(read_ref(paths, "main")?, Some(b));
    }
    fs::write(paths.join(".journal-other"), valid)?;
    assert!(recover_ref(paths, "other").is_err());
    assert!(!paths.join("other").exists());
    Ok(())
}
