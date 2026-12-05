use super::*;
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    sync::atomic::Ordering,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let serial = crate::TEMP.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("casfs-upper-wal-{}-{serial}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn log(&self) -> PathBuf {
        self.0.join("wal.log")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn identity() -> WalIdentity {
    WalIdentity {
        workspace: [1; 16],
        epoch: [2; 16],
        base: ObjectId::of(b"immutable base"),
    }
}
fn errno<T>(r: io::Result<T>) -> io::Error {
    r.err().expect("expected failure")
}

#[test]
fn known_answer_and_durable_replay() {
    assert_eq!(crc32c(b"123456789"), 0xe3069283);
    assert_eq!(crc32c(b""), 0);
    let dir = Fixture::new();
    let limits = WalLimits::default();
    let mut w = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    assert_eq!(
        errno(LockedWal::inspect(&dir.0, limits)).kind(),
        io::ErrorKind::WouldBlock
    );
    let lock = fs::metadata(dir.0.join("wal.lock")).unwrap().ino();
    assert_eq!(
        w.append(b"one").unwrap(),
        WalReceipt {
            seq: 1,
            end_offset: 147
        }
    );
    assert_eq!(w.append(&[0, 255]).unwrap().seq, 2);
    let mut rows = Vec::new();
    w.replay(|n, b| {
        rows.push((n, b.to_owned()));
        Ok(())
    })
    .unwrap();
    assert_eq!(rows, [(1, b"one".to_vec()), (2, vec![0, 255])]);
    drop(w);
    let mut visits = 0;
    let mut w = LockedWal::resume(&dir.0, identity(), limits, |n, b| {
        assert_eq!(b, &rows[visits].1);
        assert_eq!(n, rows[visits].0);
        visits += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(visits, 2);
    assert_eq!(w.append(b"after resume").unwrap().seq, 3);
    assert_eq!(fs::metadata(dir.0.join("wal.lock")).unwrap().ino(), lock);
}

#[test]
fn all_valid_incomplete_frame_prefixes_preserve_the_sealed_prefix() {
    let dir = Fixture::new();
    let limits = WalLimits::default();
    let mut w = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    let first = w.append(b"prior").unwrap();
    w.append(b"bounded second").unwrap();
    drop(w);
    let encoded = fs::read(dir.log()).unwrap();
    let boundary = first.end_offset as usize;
    for cut in boundary..encoded.len() {
        fs::write(dir.log(), &encoded[..cut]).unwrap();
        let inspect = LockedWal::inspect(&dir.0, limits).unwrap();
        assert_eq!(inspect.last_seq, 1);
        assert_eq!(inspect.tail_bytes, (cut - boundary) as u64);
        assert_eq!(fs::metadata(dir.log()).unwrap().len(), cut as u64);
        let mut calls = 0;
        let recovered = LockedWal::resume(&dir.0, identity(), limits, |n, b| {
            assert_eq!((n, b), (1, &b"prior"[..]));
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(recovered.repaired_tail_bytes(), inspect.tail_bytes);
        assert_eq!(fs::metadata(dir.log()).unwrap().len(), first.end_offset);
    }
}

#[test]
fn corruption_identity_and_callback_failure_never_repair() {
    let dir = Fixture::new();
    let limits = WalLimits::default();
    let mut w = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    let first = w.append(b"one").unwrap();
    w.append(b"two").unwrap();
    drop(w);
    let encoded = fs::read(dir.log()).unwrap();
    for &(at, cut) in &[
        (8, encoded.len()),
        (first.end_offset as usize + 4, encoded.len()),
        (encoded.len() - 1, encoded.len()),
        (encoded.len() - 10, encoded.len() - 9),
    ] {
        let mut bytes = encoded[..cut].to_vec();
        bytes[at] ^= 16;
        fs::write(dir.log(), &bytes).unwrap();
        assert_eq!(
            errno(LockedWal::resume(&dir.0, identity(), limits, |_, _| Ok(()))).kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read(dir.log()).unwrap(), bytes);
    }
    let tail = &encoded[..encoded.len() - 2];
    fs::write(dir.log(), tail).unwrap();
    let mut wrong = identity();
    wrong.epoch[0] ^= 1;
    assert!(LockedWal::resume(&dir.0, wrong, limits, |_, _| panic!(
        "wrong identity reached callback"
    ))
    .is_err());
    assert!(
        LockedWal::resume(&dir.0, identity(), limits, |_, _| Err(io::Error::other(
            "unknown typed operation"
        )))
        .is_err()
    );
    assert_eq!(fs::read(dir.log()).unwrap(), tail);
}

#[test]
fn limits_and_missing_lock_do_not_modify_existing_wal() {
    let dir = Fixture::new();
    let limits = WalLimits {
        max_record_bytes: 3,
        max_records: 1,
        max_journal_bytes: 147,
    };
    let mut w = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    assert_eq!(errno(w.append(b"")).kind(), io::ErrorKind::InvalidInput);
    assert_eq!(errno(w.append(b"four")).kind(), io::ErrorKind::InvalidInput);
    assert_eq!(w.append(b"max").unwrap().end_offset, 147);
    assert_eq!(errno(w.append(b"x")).raw_os_error(), Some(28));
    assert!(!w.is_poisoned());
    drop(w);
    let lock = dir.0.join("wal.lock");
    fs::remove_file(&lock).unwrap();
    assert!(LockedWal::inspect(&dir.0, limits).is_err());
    assert!(LockedWal::create_new(&dir.0, identity(), limits).is_err());
    assert!(!lock.exists());
}

#[test]
fn incomplete_length_and_partial_seal_must_match() {
    let dir = Fixture::new();
    let limits = WalLimits::default();
    let w = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    drop(w);
    let mut h = wire::header(&identity().epoch, 1, 1);
    h[32] = 255;
    let mut f = OpenOptions::new().append(true).open(dir.log()).unwrap();
    f.write_all(&h[..33]).unwrap();
    assert_eq!(
        errno(LockedWal::inspect(&dir.0, limits)).kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn append_write_error_fences_handle_until_reopen() {
    let dir = Fixture::new();
    let limits = WalLimits::default();
    let mut wal = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    // Same plain inode, read-only open description: the first write fails.
    wal.file = File::open(dir.log()).unwrap();
    assert!(wal.append(b"transaction").is_err());
    assert!(wal.is_poisoned());
    assert_eq!(wal.summary().last_seq, 0);
    assert!(wal.append(b"another").is_err());
    assert!(wal.replay(|_, _| Ok(())).is_err());
    drop(wal);
    assert_eq!(LockedWal::inspect(&dir.0, limits).unwrap().last_seq, 0);
}

#[test]
fn initializing_with_an_existing_lock_keeps_its_inode() {
    use std::os::unix::fs::OpenOptionsExt;

    let dir = Fixture::new();
    let lock_path = dir.0.join("wal.lock");
    let lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)
        .unwrap();
    let number = lock.metadata().unwrap().ino();
    drop(lock);
    let writer = LockedWal::create_new(&dir.0, identity(), WalLimits::default()).unwrap();
    assert_eq!(fs::metadata(lock_path).unwrap().ino(), number);
    assert_eq!(writer.summary().valid_bytes, 84);
}

#[test]
fn replay_existing_visits_the_sealed_prefix_under_lock_and_keeps_the_tail() {
    let dir = Fixture::new();
    let limits = WalLimits::default();
    let mut writer = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    let receipt = writer.append(b"first").unwrap();
    writer.append(b"partial").unwrap();
    drop(writer);

    let file = OpenOptions::new().write(true).open(dir.log()).unwrap();
    file.set_len(receipt.end_offset + 15).unwrap();
    drop(file);
    let before = fs::read(dir.log()).unwrap();
    let lock = dir.0.join("wal.lock");
    let lock_ino = fs::metadata(&lock).unwrap().ino();
    let mut visits = 0;
    let summary = LockedWal::replay_existing(&dir.0, identity(), limits, |seq, body| {
        assert_eq!((seq, body), (1, &b"first"[..]));
        assert_eq!(
            errno(LockedWal::inspect(&dir.0, limits)).kind(),
            io::ErrorKind::WouldBlock
        );
        visits += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(visits, 1);
    assert_eq!(summary.last_seq, 1);
    assert_eq!(summary.valid_bytes, receipt.end_offset);
    assert_eq!(summary.tail_bytes, 15);
    assert_eq!(fs::read(dir.log()).unwrap(), before);
    assert_eq!(fs::metadata(lock).unwrap().ino(), lock_ino);
}

#[test]
fn replay_existing_rejects_identity_before_visits_and_late_corruption_after_visits() {
    let dir = Fixture::new();
    let limits = WalLimits::default();
    let mut writer = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    writer.append(b"valid").unwrap();
    writer.append(b"will be damaged").unwrap();
    drop(writer);
    let mut bytes = fs::read(dir.log()).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(dir.log(), &bytes).unwrap();

    let mut other = identity();
    other.base = ObjectId::of(b"another base");
    let wrong = LockedWal::replay_existing(&dir.0, other, limits, |_, _| {
        panic!("identity mismatch reached a callback")
    });
    assert_eq!(errno(wrong).kind(), io::ErrorKind::InvalidData);

    let mut visited = Vec::new();
    let result = LockedWal::replay_existing(&dir.0, identity(), limits, |seq, body| {
        visited.push((seq, body.to_vec()));
        Ok(())
    });
    assert_eq!(visited, [(1, b"valid".to_vec())]);
    assert_eq!(errno(result).kind(), io::ErrorKind::InvalidData);
    assert_eq!(fs::read(dir.log()).unwrap(), bytes);
}

#[test]
fn replay_finisher_sees_classified_tail_under_lock_and_can_veto_repair() {
    let dir = Fixture::new();
    let limits = WalLimits::default();
    let mut writer = LockedWal::create_new(&dir.0, identity(), limits).unwrap();
    let prefix = writer.append(b"one").unwrap();
    writer.append(b"two").unwrap();
    drop(writer);
    let mut tail = fs::read(dir.log()).unwrap();
    tail.truncate(prefix.end_offset as usize + 4);
    fs::write(dir.log(), &tail).unwrap();

    for veto in [true, false] {
        let mut state = Vec::new();
        let resumed = LockedWal::resume_with_state(&dir.0, identity(), limits, &mut state,
            |state, seq, body| {
                state.push((seq, body.to_owned()));
                Ok(())
            },
            |state, summary| {
                assert_eq!(state.as_slice(), &[(1, b"one".to_vec())]);
                assert_eq!((summary.last_seq, summary.valid_bytes, summary.tail_bytes),
                           (1, prefix.end_offset, 4));
                assert_eq!(fs::read(dir.log())?, tail);
                assert_eq!(errno(LockedWal::inspect(&dir.0, limits)).kind(),
                           io::ErrorKind::WouldBlock);
                if veto { Err(io::Error::other("private cleanup failed")) } else { Ok(()) }
            });
        if veto {
            assert_eq!(errno(resumed).to_string(), "private cleanup failed");
            assert_eq!(fs::read(dir.log()).unwrap(), tail);
        } else {
            let resumed = resumed.unwrap();
            assert_eq!(resumed.repaired_tail_bytes(), 4);
            assert_eq!(resumed.summary().tail_bytes, 0);
            assert_eq!(fs::read(dir.log()).unwrap(), tail[..prefix.end_offset as usize]);
        }
    }
}

#[test]
fn stopped_guard_retains_single_lease_during_and_after_callbacks() -> io::Result<()> {
    let dir = Fixture::new();
    let id = identity();
    let limits = WalLimits::default();
    let mut writer = LockedWal::create_new(&dir.0, id, limits)?;
    let acquire = || StoppedWal::replay_existing(&dir.0, id, limits, |_, _| Ok(()));
    assert_eq!(errno(acquire()).kind(), io::ErrorKind::WouldBlock);
    writer.append(b"first")?;
    writer.append(&[0, 255])?;
    drop(writer);
    let raw = fs::read(dir.log())?;
    let mut visited = Vec::new();
    let guard = StoppedWal::replay_existing(&dir.0, id, limits, |seq, body| {
        assert_eq!(errno(acquire()).kind(), io::ErrorKind::WouldBlock);
        visited.push((seq, body.to_vec()));
        Ok(())
    })?;
    assert_eq!(visited, [(1, b"first".to_vec()), (2, vec![0, 255])]);
    assert_eq!(guard.summary().identity, id);
    assert_eq!(guard.summary().valid_bytes, raw.len() as u64);
    assert_eq!(guard.sealed_prefix(), ObjectId::try_of(&raw)?);
    let pinned = fs::metadata(&dir.0)?;
    assert_eq!(guard.directory_identity(), (pinned.dev(), pinned.ino()));
    for e in [
        errno(LockedWal::inspect(&dir.0, limits)),
        errno(LockedWal::resume(&dir.0, id, limits, |_, _| Ok(()))),
        errno(acquire()),
    ] {
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
    }
    guard.verify_held()?;
    drop(guard);
    let mut writer = LockedWal::resume(&dir.0, id, limits, |_, _| Ok(()))?;
    assert_eq!(writer.append(b"after drop")?.seq, 3);
    Ok(())
}

#[test]
fn stopped_digest_covers_no_part_of_an_incomplete_frame() -> io::Result<()> {
    let dir = Fixture::new();
    let id = identity();
    let limits = WalLimits::default();
    let mut writer = LockedWal::create_new(&dir.0, id, limits)?;
    let first = writer.append(b"opaque")?.end_offset as usize;
    writer.append(b"last")?;
    drop(writer);
    let raw = fs::read(dir.log())?;
    for (seq, valid, cut) in [
        (0, 84, 84), (0, 84, 85), (0, 84, first - 1),
        (1, first, first), (1, first, first + 10), (1, first, first + 41),
        (1, first, first + 44), (1, first, raw.len() - 1),
        (2, raw.len(), raw.len()),
    ] {
        fs::write(dir.log(), &raw[..cut])?;
        let mut visits = 0;
        let guard = StoppedWal::replay_existing(&dir.0, id, limits, |n, _| {
            visits += 1;
            assert_eq!(visits, n);
            Ok(())
        })?;
        assert_eq!(visits, seq);
        assert_eq!(guard.summary(), WalSummary {
            identity: id, valid_bytes: valid as u64, tail_bytes: (cut-valid) as u64, last_seq: seq,
        });
        assert_eq!(guard.sealed_prefix(), ObjectId::try_of(&raw[..valid])?);
        guard.verify_held()?;
        assert_eq!(fs::read(dir.log())?, &raw[..cut]);
    }
    Ok(())
}

#[test]
fn stopped_errors_preserve_bytes_and_release_ownership() -> io::Result<()> {
    let dir = Fixture::new();
    let id = identity();
    let limits = WalLimits::default();
    let mut writer = LockedWal::create_new(&dir.0, id, limits)?;
    writer.append(b"one")?;
    writer.append(b"two")?;
    drop(writer);
    let good = fs::read(dir.log())?;
    let mut wrong = id;
    wrong.workspace[0] ^= 1;
    assert_eq!(errno(StoppedWal::replay_existing(&dir.0, wrong, limits, |_, _| {
        panic!("wrong identity reached the callback")
    })).kind(), io::ErrorKind::InvalidData);
    let expected_error = io::ErrorKind::Unsupported;
    let error = errno(StoppedWal::replay_existing(&dir.0, id, limits, |_, _| {
        Err(io::Error::new(expected_error, "caller rejected typed body"))
    }));
    assert_eq!(error.kind(), expected_error);
    for cap in [
        WalLimits { max_records: 1, ..limits },
        WalLimits { max_journal_bytes: good.len() as u64 - 1, ..limits },
        WalLimits { max_record_bytes: 2, ..limits },
    ] {
        assert_eq!(errno(StoppedWal::replay_existing(&dir.0, id, cap, |_, _| Ok(()))).kind(),
                   io::ErrorKind::InvalidData);
    }
    assert_eq!(fs::read(dir.log())?, good);
    let mut corrupt = good.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(dir.log(), &corrupt)?;
    let mut visits = 0;
    assert_eq!(errno(StoppedWal::replay_existing(&dir.0, id, limits, |_, _| {
        visits += 1;
        Ok(())
    })).kind(), io::ErrorKind::InvalidData);
    assert_eq!(visits, 1);
    assert_eq!(fs::read(dir.log())?, corrupt);
    fs::write(dir.log(), &good)?;
    assert_eq!(LockedWal::inspect(&dir.0, limits)?.last_seq, 2);
    Ok(())
}

#[test]
fn stopped_guard_rechecks_original_log_stamp_and_named_inode() -> io::Result<()> {
    let dir = Fixture::new();
    let id = identity();
    let limits = WalLimits::default();
    drop(LockedWal::create_new(&dir.0, id, limits)?);
    let guard = StoppedWal::replay_existing(&dir.0, id, limits, |_, _| Ok(()))?;
    let raw = fs::read(dir.log())?;
    OpenOptions::new().append(true).open(dir.log())?.write_all(b"U")?;
    assert_eq!(guard.verify_held().unwrap_err().kind(), io::ErrorKind::InvalidData);
    drop(guard);
    fs::write(dir.log(), &raw)?;
    let guard = StoppedWal::replay_existing(&dir.0, id, limits, |_, _| Ok(()))?;
    let old = dir.0.join("previous");
    fs::rename(dir.log(), &old)?;
    fs::copy(&old, dir.log())?;
    assert_eq!(guard.verify_held().unwrap_err().kind(), io::ErrorKind::InvalidData);
    Ok(())
}
