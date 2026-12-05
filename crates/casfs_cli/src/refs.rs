//! Durable compare-and-swap publication of named generations in a trusted,
//! private local Linux directory. All writers must use this protocol.
mod inspect;
mod journal;
use casfs_core::ObjectId;
pub use inspect::{inspect_ref, inspect_refs, RefDiagnostics, RefStatus};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::unix::{fs::OpenOptionsExt, io::AsRawFd},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const NOFOLLOW: i32 = 0o400000;
const DIRECTORY: i32 = 0o200000;
const NONBLOCK: i32 = 0o4000;
const LOCK_EX: i32 = 2;
static NONCE: AtomicU64 = AtomicU64::new(0);

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publish {
    Published {
        previous: Option<ObjectId>,
        current: ObjectId,
    },
    Conflict {
        expected: Option<ObjectId>,
        current: Option<ObjectId>,
    },
}

pub fn validate_name(name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b));
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(ErrorKind::InvalidInput, "invalid ref name"))
    }
}

struct RefDirectory {
    directory: File,
    anchor: PathBuf,
}

impl RefDirectory {
    fn open(path: &Path) -> io::Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(DIRECTORY | NOFOLLOW)
            .open(path)?;
        let anchor = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        Ok(Self { directory, anchor })
    }

    fn current(&self, name: &str) -> io::Result<Option<ObjectId>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | NONBLOCK)
            .open(self.anchor.join(name))
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let malformed = || io::Error::new(ErrorKind::InvalidData, "invalid ref record");
        if !file.metadata()?.is_file() {
            return Err(malformed());
        }
        let mut record = Vec::new();
        file.take(66).read_to_end(&mut record)?;
        if record.len() != 65 || record[64] != b'\n' {
            return Err(malformed());
        }
        let hex = std::str::from_utf8(&record[..64]).map_err(|_| malformed())?;
        hex.parse().map(Some).map_err(|_| malformed())
    }

    fn lock(&self, name: &str) -> io::Result<File> {
        // Lock a stable inode independent of the ref inode that rename replaces.
        // Never delete a lock file, including after process death.
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(NOFOLLOW | NONBLOCK)
            .open(self.anchor.join(format!(".lock-{name}")))?;
        if !lock.metadata()?.is_file() {
            return Err(io::Error::new(ErrorKind::InvalidData, "invalid ref lock"));
        }
        loop {
            // SAFETY: the file remains owned here and throughout publication.
            if unsafe { flock(lock.as_raw_fd(), LOCK_EX) } == 0 {
                return Ok(lock);
            }
            let e = io::Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

struct Pending(Option<PathBuf>);
impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

impl Pending {
    fn install(&mut self, target: &Path) -> io::Result<()> {
        fs::rename(self.0.as_ref().unwrap(), target)?;
        self.0 = None;
        Ok(())
    }
}

impl RefDirectory {
    fn temporary(&self) -> io::Result<(Pending, File)> {
        loop {
            let seq = NONCE.fetch_add(1, Ordering::Relaxed);
            let path = self
                .anchor
                .join(format!(".pending-{}-{seq}", std::process::id()));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok((Pending(Some(path)), file)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn mirror(&self, name: &str, root: Option<ObjectId>, inject: bool) -> io::Result<()> {
        let path = self.anchor.join(name);
        if let Some(root) = root {
            let (mut pending, mut f) = self.temporary()?;
            writeln!(f, "{root}")?;
            f.sync_all()?;
            pending.install(&path)?;
        } else {
            fs::remove_file(path)?;
        }
        if inject {
            barrier("REF_RENAMED")?;
        }
        self.directory.sync_all()?;
        if inject {
            barrier("DIR_SYNCED")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Recovery {
    pub root: Option<ObjectId>,
    pub sequence: u64,
    pub truncated_bytes: u64,
    pub repaired: bool,
}

fn replay(
    directory: &RefDirectory,
    name: &str,
    check: impl FnOnce(Option<ObjectId>) -> io::Result<()>,
    mut visit: impl FnMut(Option<ObjectId>),
) -> io::Result<(journal::Journal, Recovery)> {
    let mut journal = match journal::Journal::open(directory, name, true, u64::MAX, &mut visit)? {
        Some(journal) => {
            check(journal.root)?;
            journal
        }
        None => {
            let legacy = directory.current(name)?;
            check(legacy)?;
            visit(legacy);
            journal::Journal::initialize(directory, name, legacy)?
        }
    };
    // Determine a safe repair target before truncating any trailing bytes.
    let mirror = directory.current(name);
    let repaired = match mirror {
        Ok(value) => value != journal.root,
        Err(e)
            if e.kind() == ErrorKind::InvalidData
                && fs::symlink_metadata(directory.anchor.join(name))?.is_file() =>
        {
            true
        }
        Err(e) => return Err(e),
    };
    journal.make_durable(directory)?;
    if repaired {
        directory.mirror(name, journal.root, false)?;
    }
    let report = Recovery {
        root: journal.root,
        sequence: journal.sequence,
        truncated_bytes: journal.tail,
        repaired,
    };
    Ok((journal, report))
}

pub fn read_ref(refs: &Path, name: &str) -> io::Result<Option<ObjectId>> {
    validate_name(name)?;
    RefDirectory::open(refs)?.current(name)
}

pub fn recover_ref(refs: &Path, name: &str) -> io::Result<Recovery> {
    recover_ref_checked(refs, name, |_| Ok(()))
}

pub fn recover_ref_checked(
    refs: &Path,
    name: &str,
    check: impl FnOnce(Option<ObjectId>) -> io::Result<()>,
) -> io::Result<Recovery> {
    validate_name(name)?;
    let directory = RefDirectory::open(refs)?;
    let _lock = directory.lock(name)?;
    Ok(replay(&directory, name, check, |_| {})?.1)
}

pub fn publish_ref(
    refs: &Path,
    name: &str,
    expected: Option<ObjectId>,
    next: ObjectId,
) -> io::Result<Publish> {
    publish_ref_checked(refs, name, expected, next, |_| Ok(()))
}

/// The caller makes the next object closure durable before publication. An error
/// after the seal may correspond to a committed decision. Recovery inspects it.
pub fn publish_ref_checked(
    refs: &Path,
    name: &str,
    expected: Option<ObjectId>,
    next: ObjectId,
    check: impl FnOnce(Option<ObjectId>) -> io::Result<()>,
) -> io::Result<Publish> {
    decide(refs, name, expected, next, false, check)
}

/// Append a decision targeting a previously sealed value of this exact ref.
pub fn rollback_ref_checked(
    refs: &Path,
    name: &str,
    expected: ObjectId,
    target: ObjectId,
    check: impl FnOnce(Option<ObjectId>) -> io::Result<()>,
) -> io::Result<Publish> {
    decide(refs, name, Some(expected), target, true, check)
}

fn decide(
    refs: &Path,
    name: &str,
    expected: Option<ObjectId>,
    next: ObjectId,
    historical_only: bool,
    check: impl FnOnce(Option<ObjectId>) -> io::Result<()>,
) -> io::Result<Publish> {
    validate_name(name)?;
    let directory = RefDirectory::open(refs)?;
    let _lock = directory.lock(name)?;
    let mut known = false;
    let (mut journal, recovered) = replay(&directory, name, check, |decision| {
        known |= decision == Some(next);
    })?;
    let current = recovered.root;
    if current != expected {
        return Ok(Publish::Conflict { expected, current });
    }
    if historical_only && !known {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target was never sealed for this reference",
        ));
    }
    if expected == Some(next) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "next generation equals its parent",
        ));
    }
    barrier("DATA_SYNCED")?;
    journal.append(name, next)?;
    directory.mirror(name, Some(next), true)?;
    Ok(Publish::Published {
        previous: expected,
        current: next,
    })
}

/// Explicit fault-injection handshake for a disposable test publisher. Both
/// environment settings are required; ordinary publication never waits.
fn barrier(phase: &str) -> io::Result<()> {
    use std::os::fd::FromRawFd;
    extern "C" {
        fn dup(fd: i32) -> i32;
        fn raise(sig: i32) -> i32;
    }
    if std::env::var("CASFS_TEST_BARRIER").ok().as_deref() != Some(phase) {
        return Ok(());
    }
    let Some(value) = std::env::var_os("CASFS_TEST_BARRIER_FD") else {
        return Ok(());
    };
    let fd = value
        .to_str()
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|&n| n >= 3)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "invalid barrier descriptor"))?;
    // dup validates the inherited descriptor; own only its duplicate.
    let owned = unsafe { dup(fd) };
    if owned < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pipe = unsafe { File::from_raw_fd(owned) };
    writeln!(pipe, "{phase}")?;
    drop(pipe);
    if unsafe { raise(19) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
