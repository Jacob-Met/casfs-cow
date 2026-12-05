//! End-to-end checks on real pack files, directory roots and parity shards.
//! The crash harness only kills its own child and uses a fresh private store.
#![forbid(unsafe_code)]
use casfs_epoch_gc::{ObjectId, Snapshot, Store};
use casfs_prolly::Directory;
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Write},
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Command, Stdio},
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};

fn check(ok: bool, message: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, message))
    }
}

pub fn rollback_10k() -> io::Result<Duration> {
    let entries: BTreeMap<_, _> = (0..10000u32)
        .map(|i| (i.to_be_bytes().to_vec(), ObjectId::of(&i.to_le_bytes())))
        .collect();
    let mut d = Directory::default();
    let full = d.commit(&entries);
    let alternate: BTreeMap<_, _> = entries
        .iter()
        .rev()
        .skip(100)
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    let smaller = d.commit(&alternate);
    let mut independent = Directory::default();
    independent.commit(&alternate);
    let reverse = entries.iter().rev().map(|(k, v)| (k.clone(), *v)).collect();
    check(
        full == independent.commit(&reverse) && smaller != full,
        "directory root depends on edit history",
    )?;
    const EVEN_ROOT_HEX: &str = "8cf33df3816fd23110560e147604da338dde047a90a84b30f41559a51831fb9e";
    const ODD_ROOT_HEX: &str = "abeb7567a6931d6b3fd69720dced84ce6e553a57fa31c8a674daf6781306931f";
    check(
        EVEN_ROOT_HEX != ODD_ROOT_HEX
            && full.to_string() == EVEN_ROOT_HEX
            && smaller.to_string() == ODD_ROOT_HEX,
        "precomputed root digest mismatch",
    )?;
    let mut worst = Duration::ZERO;
    for n in 0..1001 {
        let root = if n % 2 == 0 { full } else { smaller };
        let begin = Instant::now();
        let ok = d.rollback(std::hint::black_box(root));
        let elapsed = begin.elapsed();
        let expected_hex = if n % 2 == 0 { EVEN_ROOT_HEX } else { ODD_ROOT_HEX };
        check(
            ok && d.head().map(|h| h.to_string()).as_deref() == Some(expected_hex),
            "rollback selected wrong root",
        )?;
        worst = worst.max(elapsed);
    }
    for (name, id) in &entries {
        check(d.get(full, name) == Some(*id), "rollback lost a file")?;
    }
    Ok(worst)
}

pub fn four_shard_bitrot() -> io::Result<usize> {
    use casfs_rs_healer::{encode, read, Manifest, TOTAL};
    let data: Vec<_> = (0..1501).map(|i| ((i * 17 + i / 11) % 251) as u8).collect();
    let (manifest, original) = encode(&data);
    let manifest = Manifest::open(&manifest.encode(), manifest.id())
        .map_err(|_| io::Error::other("bad manifest"))?;
    let mut count = 0;
    for a in 0..TOTAL {
        for b in a + 1..TOTAL {
            for c in b + 1..TOTAL {
                for d in c + 1..TOTAL {
                    let mut shards = original.clone();
                    let mut mask = 0;
                    for pos in [a, b, c, d] {
                        shards[pos].as_mut().unwrap()[pos] ^= 1 << (pos % 8);
                        mask |= 1u16 << pos;
                    }
                    let (out, report) = read(&manifest, &mut shards)
                        .map_err(|_| io::Error::other("four-shard repair failed"))?;
                    check(
                        out == data
                            && shards == original
                            && report.corrupt == mask
                            && report.missing == 0,
                        "unauthenticated recovered stripe",
                    )?;
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}

fn blobs(seed: u64) -> [Vec<u8>; 3] {
    std::array::from_fn(|i| {
        let mut out = vec![i as u8; 4096 + (seed as usize & 255)];
        out[..8].copy_from_slice(&seed.to_le_bytes());
        out
    })
}
fn state(snapshot: &Snapshot, b: &[Vec<u8>; 3]) -> io::Result<bool> {
    let ids = b.each_ref().map(|x| ObjectId::of(x));
    let got: Vec<_> = snapshot.ids().collect();
    check(
        got.len() == 2 && got.contains(&ids[1]),
        "torn root or missing shared blob",
    )?;
    let new = got.contains(&ids[2]);
    check(got.contains(&ids[0]) != new, "mixed old/new root")?;
    for i in [1, if new { 2 } else { 0 }] {
        check(snapshot.get(ids[i])? == b[i], "incorrect persisted blob")?;
    }
    Ok(new)
}
fn delay(seed: u64, actor: u32) {
    let mixed = seed
        .wrapping_mul(0x9e3779b97f4a7c15)
        .rotate_left(actor * 17);
    for _ in 0..(mixed & 7) {
        thread::yield_now();
    }
    thread::sleep(Duration::from_micros((mixed >> 8) & 127));
}
fn event(name: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "CAS-SEAL/{name}")?;
    out.flush()
}

/// Run only in the designated child against the parent-created store.
/// The coordinator consumes flushed call/return records before interrupting the process.
pub fn worker(dir: &Path, seed: u64) -> io::Result<()> {
    let s = Store::open(dir)?;
    let b = blobs(seed);
    let pinned = s.snapshot();
    check(!state(&pinned, &b)?, "worker did not start at old root")?;
    let start = Barrier::new(4);
    thread::scope(|scope| -> io::Result<()> {
        let writer = scope.spawn(|| -> io::Result<()> {
            start.wait();
            delay(seed, 0);
            event("WRITE_BEGIN")?;
            let head = s.commit(&[ObjectId::of(&b[0])], &[&b[2]])?;
            check(state(&head, &b)?, "acknowledged wrong root")?;
            event("WRITE_ACK")
        });
        let gc = scope.spawn(|| -> io::Result<()> {
            start.wait();
            delay(seed, 1);
            event("GC_BEGIN")?;
            state(&s.compact()?, &b)?;
            event("GC_END")
        });
        let reader = scope.spawn(|| -> io::Result<()> {
            start.wait();
            delay(seed, 2);
            let mut saw_new = false;
            for _ in 0..4 {
                event("READ_BEGIN")?;
                let seen = state(&s.snapshot(), &b)?;
                check(!saw_new || seen, "non-monotonic clone")?;
                saw_new |= seen;
                event(if seen { "READ_NEW" } else { "READ_OLD" })?;
                check(!state(&pinned.clone(), &b)?, "old clone lost a blob")?;
                thread::yield_now();
            }
            Ok(())
        });
        start.wait();
        writer
            .join()
            .map_err(|_| io::Error::other("writer panic"))??;
        gc.join().map_err(|_| io::Error::other("GC panic"))??;
        reader
            .join()
            .map_err(|_| io::Error::other("reader panic"))??;
        check(
            !state(&pinned, &b)? && state(&s.snapshot(), &b)?,
            "clone isolation at quiescence",
        )?;
        event("DONE")
    })
}

#[derive(Debug)]
pub struct CrashResult {
    pub recovered_new: bool,
    pub acknowledged: bool,
    pub completed: bool,
}

/// The child command must dispatch worker(directory, seed) using the two
/// supplied environment variables. The executable is never selected from guest data.
pub fn crash_schedule(seed: u64, mut child_command: Command) -> io::Result<CrashResult> {
    let dir = tempfile::tempdir()?;
    let b = blobs(seed);
    {
        let s = Store::open(dir.path())?;
        s.commit(&[], &[&b[0], &b[1]])?;
    }
    let (reader, writer) = UnixStream::pair()?;
    reader.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut child = child_command
        .env("CASFS_SEAL_CHILD_DIR", dir.path())
        .env("CASFS_SEAL_SEED", seed.to_string())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::inherit())
        .spawn()?;
    // Command retains its Stdio descriptor; drop it so EOF follows the child's exit.
    drop(child_command);
    let cut = ["GC_BEGIN", "WRITE_BEGIN", "READ_OLD", "WRITE_ACK", "DONE"][(seed % 5) as usize];
    let mut events = Vec::new();
    let mut killed = false;
    let read_log = (|| -> io::Result<()> {
        let mut lines = BufReader::new(reader);
        loop {
            let mut line = String::new();
            if lines.read_line(&mut line)? == 0 {
                break;
            }
            if let Some((_, suffix)) = line.split_once("CAS-SEAL/") {
                let name = suffix.trim();
                events.push(name.to_owned());
                // A reader can miss the old root. DONE is its deterministic fallback.
                if !killed && (name == cut || name == "DONE") {
                    child.kill()?;
                    killed = true;
                }
            }
        }
        Ok(())
    })();
    if !killed {
        let _ = child.kill();
    }
    let status = child.wait()?;
    read_log?;
    use std::os::unix::process::ExitStatusExt;
    check(
        killed && status.signal() == Some(9),
        "child did not reach designated interruption",
    )?;
    let mut started = false;
    let mut ack = false;
    let mut completed = false;
    let mut reading = None;
    let mut saw_new = false;
    for e in events {
        match e.as_str() {
            "WRITE_BEGIN" => started = true,
            "WRITE_ACK" => {
                check(started, "orphan acknowledgement")?;
                ack = true;
            }
            "READ_BEGIN" => reading = Some(ack),
            "READ_OLD" => {
                check(
                    reading.take() == Some(false) && !saw_new,
                    "old root after committed write",
                )?;
            }
            "READ_NEW" => {
                check(
                    reading.take().is_some() && started,
                    "observed unpublished write",
                )?;
                saw_new = true;
            }
            "DONE" => completed = true,
            "GC_BEGIN" | "GC_END" => {}
            _ => return Err(io::Error::other("unexpected worker event")),
        }
    }
    let recovered_new = state(&Store::open(dir.path())?.snapshot(), &b)?;
    check(
        (!ack && !saw_new) || recovered_new,
        "acknowledged or observed data lost on crash",
    )?;
    check(started || !recovered_new, "uninvoked update became visible")?;
    Ok(CrashResult {
        recovered_new,
        acknowledged: ack,
        completed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn child_or_quiescent_control() {
        if let Some(dir) = std::env::var_os("CASFS_SEAL_CHILD_DIR") {
            let seed = std::env::var("CASFS_SEAL_SEED").unwrap().parse().unwrap();
            worker(Path::new(&dir), seed).unwrap();
            // Parent was notified via DONE. Keep the process alive for its
            // deliberate SIGKILL, with a bounded wait if the coordinator dies.
            thread::sleep(Duration::from_secs(6));
            panic!("crash coordinator did not terminate its worker");
        }
        let d = tempfile::tempdir().unwrap();
        let b = blobs(123);
        {
            let s = Store::open(d.path()).unwrap();
            s.commit(&[], &[&b[0], &b[1]]).unwrap();
        }
        worker(d.path(), 123).unwrap();
        assert!(state(&Store::open(d.path()).unwrap().snapshot(), &b).unwrap());
    }

    #[test]
    fn thousand_independent_crash_histories() {
        let exe = std::env::current_exe().unwrap();
        let mut old = 0;
        let mut new = 0;
        let mut acknowledged = 0;
        let mut completed = 0;
        for seed in 0..1000 {
            let mut cmd = Command::new(&exe);
            cmd.args([
                "--exact",
                "tests::child_or_quiescent_control",
                "--nocapture",
                "--test-threads=1",
            ]);
            let r = crash_schedule(seed, cmd).unwrap_or_else(|e| panic!("schedule {seed}: {e}"));
            if r.recovered_new {
                new += 1;
            } else {
                old += 1;
            }
            acknowledged += usize::from(r.acknowledged);
            completed += usize::from(r.completed);
        }
        assert_eq!(new + old, 1000);
        assert!(old > 0 && new > 0 && acknowledged >= 400 && completed >= 200);
        println!("1000 SIGKILL histories: old={old}, new={new}, acknowledged={acknowledged}, quiescent={completed}");
    }

    #[test]
    fn history_independent_10k_rollback() {
        let worst = rollback_10k().unwrap();
        println!("10k files; maximum of 1001 checked rollbacks: {worst:?}");
        assert!(worst < Duration::from_micros(450));
    }

    #[test]
    fn all_four_shard_corruption_patterns_are_repaired() {
        assert_eq!(four_shard_bitrot().unwrap(), 1001);
    }
}
