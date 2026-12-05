use super::trace::{invalid, Action};
use casfs_core::ObjectId;
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt},
        io::IntoRawFd,
    },
    path::PathBuf,
};

#[link(name = "c")]
extern "C" {
    fn close(fd: i32) -> i32;
    fn truncate(path: *const std::os::raw::c_char, length: i64) -> i32;
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Done,
    Wrote(usize),
    Read(usize, ObjectId),
    Errno(i32),
}

impl Outcome {
    pub(super) fn errno(&self) -> i32 {
        match self {
            Self::Errno(n) => *n,
            _ => 0,
        }
    }

    pub(super) fn json(&self) -> String {
        match self {
            Self::Done => "{\"errno\":0}".to_owned(),
            Self::Wrote(n) => format!("{{\"errno\":0,\"count\":{n}}}"),
            Self::Read(n, digest) => {
                format!("{{\"errno\":0,\"count\":{n},\"sha256\":\"{digest}\"}}")
            }
            Self::Errno(n) => format!("{{\"errno\":{n}}}"),
        }
    }
}

pub(super) struct World {
    pub root: PathBuf,
    pub handles: BTreeMap<u32, File>,
}

impl World {
    pub(super) fn new(root: PathBuf) -> Self {
        Self {
            root,
            handles: BTreeMap::new(),
        }
    }

    pub(super) fn execute(&mut self, action: &Action) -> io::Result<Outcome> {
        match self.syscall(action) {
            Ok(value) => Ok(value),
            Err(e) => match e.raw_os_error() {
                Some(errno) => Ok(Outcome::Errno(errno)),
                None => Err(e),
            },
        }
    }

    fn fd(&self, id: u32) -> io::Result<&File> {
        self.handles
            .get(&id)
            .ok_or_else(|| invalid("missing trace handle"))
    }

    fn syscall(&mut self, action: &Action) -> io::Result<Outcome> {
        use Action::*;
        match action {
            Mkdir(p, mode) => DirBuilder::new().mode(*mode).create(self.root.join(p))?,
            Create(p, mode) => {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(*mode)
                    .open(self.root.join(p))?;
            }
            Open(p, id) => {
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(self.root.join(p))?;
                self.handles.insert(*id, f);
            }
            Close(id) => {
                let f = self
                    .handles
                    .remove(id)
                    .ok_or_else(|| invalid("missing trace handle"))?;
                // Ownership moves to close exactly once, including on Linux EINTR.
                if unsafe { close(f.into_raw_fd()) } == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Read(id, offset, len) => {
                let mut data = vec![0; *len];
                let count = self.fd(*id)?.read_at(&mut data, *offset)?;
                return Ok(Outcome::Read(count, ObjectId::of(&data[..count])));
            }
            Write(id, offset, data) => {
                return self.fd(*id)?.write_at(data, *offset).map(Outcome::Wrote)
            }
            Truncate(p, len) => {
                let path = CString::new(self.root.join(p).as_os_str().as_bytes())
                    .map_err(|_| invalid("NUL in path"))?;
                // The CString is live for the call; length is bounded by trace validation.
                if unsafe { truncate(path.as_ptr(), *len as i64) } == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ftruncate(id, len) => self.fd(*id)?.set_len(*len)?,
            Chmod(p, m) => fs::set_permissions(self.root.join(p), Permissions::from_mode(*m))?,
            Link(a, b) => fs::hard_link(self.root.join(a), self.root.join(b))?,
            Symlink(target, p) => symlink(target, self.root.join(p))?,
            Rename(a, b) => fs::rename(self.root.join(a), self.root.join(b))?,
            Unlink(p) => fs::remove_file(self.root.join(p))?,
            Rmdir(p) => fs::remove_dir(self.root.join(p))?,
            Checkpoint => {}
        }
        Ok(Outcome::Done)
    }
}
