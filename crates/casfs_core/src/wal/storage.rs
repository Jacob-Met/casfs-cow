//! A caller owns the private directory and stable lock name. Cooperating
//! processes all flock independent open descriptions of that same inode.
use super::bad;
use crate::pinned;
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};

extern "C" {
    fn geteuid() -> u32;
    fn flock(fd: i32, operation: i32) -> i32;
}

fn same(left: &Metadata, right: &Metadata) -> bool {
    (left.dev(), left.ino()) == (right.dev(), right.ino())
}

pub(super) struct Lease {
    pub directory: File,
    lock: File,
    original: PathBuf,
}

impl Lease {
    fn regular(info: &Metadata, dir: &Metadata, lock: bool) -> io::Result<()> {
        if !info.is_file()
            || info.mode() & 0o7777 != 0o600
            || info.uid() != dir.uid()
            || info.dev() != dir.dev()
            || info.nlink() != 1
            || (lock && info.len() != 0)
        {
            return Err(bad("invalid WAL regular file identity, mode or link count"));
        }
        Ok(())
    }

    pub fn acquire(path: &Path, initialize: bool) -> io::Result<Self> {
        let normalized: PathBuf = path.components().collect();
        let pin = pinned::pin(&normalized)?;
        let info = pin.metadata()?;
        if !info.is_dir() || info.uid() != unsafe { geteuid() } || info.mode() & 0o7777 != 0o700 {
            return Err(bad("WAL directory must be caller-owned mode 0700"));
        }
        let directory = File::open(pinned::fdpath(&pin))?;
        let base = pinned::fdpath(&directory);
        let original = fs::canonicalize(&base)?;
        let lockpath = base.join("wal.lock");
        let lock = match pinned::pin(&lockpath) {
            Ok(pin) => {
                Self::regular(&pin.metadata()?, &info, true)?;
                File::open(pinned::fdpath(&pin))?
            }
            Err(e) if initialize && e.kind() == io::ErrorKind::NotFound => {
                match fs::symlink_metadata(base.join("wal.log")) {
                    Ok(_) => return Err(bad("existing WAL has no lock inode")),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                match OpenOptions::new()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .mode(0o600)
                    .open(&lockpath)
                {
                    Ok(file) => file,
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        let pin = pinned::pin(&lockpath)?;
                        Self::regular(&pin.metadata()?, &info, true)?;
                        File::open(pinned::fdpath(&pin))?
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };
        Self::regular(&lock.metadata()?, &info, true)?;
        loop {
            if unsafe { flock(lock.as_raw_fd(), 2 | 4) } == 0 {
                break;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        let lease = Self {
            directory,
            lock,
            original,
        };
        lease.check(None)?;
        if initialize {
            // A previous initialization may have stopped after creating the
            // lock. Persist this exact inode and its name under flock before
            // wal.log can appear in the directory.
            lease.lock.sync_all()?;
            lease.directory.sync_all()?;
        }
        Ok(lease)
    }

    pub fn check(&self, file: Option<&File>) -> io::Result<()> {
        let dir = self.directory.metadata()?;
        let named = fs::symlink_metadata(&self.original)?;
        if !same(&dir, &named) || dir.mode() & 0o7777 != 0o700 || dir.uid() != unsafe { geteuid() }
        {
            return Err(bad("WAL directory changed"));
        }
        let path = pinned::fdpath(&self.directory);
        for (held, name, is_lock) in std::iter::once((&self.lock, "wal.lock", true))
            .chain(file.map(|f| (f, "wal.log", false)))
        {
            let named = fs::symlink_metadata(path.join(name))?;
            Self::regular(&named, &dir, is_lock)?;
            if !same(&named, &held.metadata()?) {
                return Err(bad("WAL file identity changed"));
            }
        }
        Ok(())
    }

    pub fn log(&self, create: bool, write: bool) -> io::Result<File> {
        let path = pinned::fdpath(&self.directory).join("wal.log");
        let file = if create {
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(path)?
        } else {
            let pin = pinned::pin(&path)?;
            Self::regular(&pin.metadata()?, &self.directory.metadata()?, false)?;
            OpenOptions::new()
                .read(true)
                .write(write)
                .open(pinned::fdpath(&pin))?
        };
        self.check(Some(&file))?;
        Ok(file)
    }
}
