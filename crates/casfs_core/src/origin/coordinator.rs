//! Advisory local-cache coordination for cooperating processes. The caller
//! owns a private, stable directory; replacing a lock inode breaks advisory
//! locking. Shards are never removed, even when a transfer fails.
use crate::{pinned, ObjectId};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
    fn geteuid() -> u32;
}

const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message)
}

fn lock(file: &File, flags: i32) -> io::Result<()> {
    loop {
        if unsafe { flock(file.as_raw_fd(), flags) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[derive(Debug)]
pub(super) struct Coordinator {
    directory: File,
    original: PathBuf,
    device: u64,
    uid: u32,
}

impl Coordinator {
    pub(super) fn open(path: &Path, cache: &Path, origin: &File) -> io::Result<Self> {
        let directory = pinned::pin(&path.components().collect::<PathBuf>())?;
        let info = directory.metadata()?;
        let uid = unsafe { geteuid() };
        if !info.is_dir() || info.uid() != uid || info.mode() & 0o7777 != 0o700 {
            return Err(invalid(
                "coordination directory must be caller-owned and mode 0700",
            ));
        }
        let cache_info = fs::metadata(cache)?;
        if info.dev() != cache_info.dev() {
            return Err(invalid(
                "coordination directory and cache must share a device",
            ));
        }
        if [cache_info, origin.metadata()?]
            .iter()
            .any(|other| (info.dev(), info.ino()) == (other.dev(), other.ino()))
        {
            return Err(invalid(
                "coordination directory aliases an object directory",
            ));
        }
        let original = fs::canonicalize(pinned::fdpath(&directory))?;
        let origin = fs::canonicalize(pinned::fdpath(origin))?;
        for other in [cache, origin.as_path()] {
            if original.starts_with(other) || other.starts_with(&original) {
                return Err(invalid(
                    "coordination directory must be disjoint from object directories",
                ));
            }
        }
        Ok(Self {
            directory,
            original,
            device: info.dev(),
            uid,
        })
    }

    fn check_directory(&self) -> io::Result<()> {
        let pinned = self.directory.metadata()?;
        let current = fs::symlink_metadata(&self.original)?;
        if !current.is_dir()
            || current.dev() != pinned.dev()
            || current.ino() != pinned.ino()
            || pinned.uid() != self.uid
            || pinned.mode() & 0o7777 != 0o700
        {
            return Err(invalid(
                "coordination directory identity or access mode changed",
            ));
        }
        Ok(())
    }

    fn check_shard(&self, info: &Metadata) -> io::Result<()> {
        if !info.is_file()
            || info.uid() != self.uid
            || info.dev() != self.device
            || info.mode() & 0o7777 != 0o600
            || info.nlink() != 1
            || info.len() != 0
        {
            return Err(invalid("invalid coordination shard"));
        }
        Ok(())
    }

    pub(super) fn acquire(&self, id: ObjectId, waited: impl FnOnce()) -> io::Result<File> {
        self.check_directory()?;
        let shard = id.0[0] & 63;
        let path = pinned::fdpath(&self.directory).join(format!("flight-{shard:02x}.lock"));
        // create_new is exclusive and does not follow a final symlink. For an
        // existing entry, O_PATH pins its type before opening (including FIFOs).
        // Each acquire opens a fresh CLOEXEC description, even within one PID.
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let pin = pinned::pin(&path)?;
                self.check_shard(&pin.metadata()?)?;
                File::open(pinned::fdpath(&pin))?
            }
            Err(error) => return Err(error),
        };
        self.check_shard(&file.metadata()?)?;
        match lock(&file, LOCK_EX | LOCK_NB) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                waited();
                lock(&file, LOCK_EX)?;
            }
            Err(error) => return Err(error),
        }
        self.check_directory()?;
        let named = fs::symlink_metadata(&path)?;
        let held = file.metadata()?;
        self.check_shard(&named)?;
        if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
            return Err(invalid("coordination shard changed while locking"));
        }
        Ok(file)
    }
}
