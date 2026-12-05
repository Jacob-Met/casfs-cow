//! Reap only recognized artifacts of an independently authenticated dead
//! session. The caller holds its exclusive upper lease throughout both steps
//! and excludes non-cooperating writers under the private-directory contract.
use std::{
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
    },
};

extern "C" {
    fn unlinkat(dirfd: i32, name: *const std::ffi::c_char, flags: i32) -> i32;
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn fd_path(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

fn mount_id(file: &File) -> io::Result<u64> {
    fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
        .ok_or_else(|| invalid("missing mount identity"))
}

struct Entry {
    name: OsString,
    dev: u64,
    ino: u64,
    file_type: fs::FileType,
}

impl Entry {
    fn from_metadata(name: OsString, stat: &Metadata) -> Self {
        Self {
            name,
            dev: stat.dev(),
            ino: stat.ino(),
            file_type: stat.file_type(),
        }
    }

    fn verify(&self, parent: &File, mount: u64) -> io::Result<()> {
        let (_, current) = pin(parent, &self.name, mount)?;
        if (current.dev(), current.ino(), current.file_type())
            != (self.dev, self.ino, self.file_type)
        {
            return Err(invalid("ephemeral entry identity changed"));
        }
        Ok(())
    }

    fn remove(&self, parent: &File, mount: u64) -> io::Result<()> {
        self.verify(parent, mount)?;
        let name = c_name(&self.name)?;
        let flags = if self.file_type.is_dir() { 0x200 } else { 0 };
        // SAFETY: parent and the terminated leaf name stay live across unlinkat.
        if unsafe { unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| invalid("invalid directory entry"))
}

fn pin(parent: &File, name: &OsStr, mount: u64) -> io::Result<(File, Metadata)> {
    let name = c_name(name)?;
    // O_PATH | O_CLOEXEC | O_NOFOLLOW pins special entries without opening
    // their payload, triggering a FIFO wait, or following a symlink.
    let flags = 0o10000000 | 0o2000000 | 0o400000;
    // SAFETY: enumeration produced a leaf name; parent is a live directory fd.
    let fd = unsafe { super::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    if mount_id(&file)? != mount {
        return Err(invalid("foreign mount in ephemeral upper"));
    }
    let stat = file.metadata()?;
    Ok((file, stat))
}

fn payload_name(name: &OsStr) -> bool {
    name.as_bytes().strip_prefix(b"inode-").is_some_and(|hex| {
        hex.len() == 16
            && hex
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    })
}

struct Payloads {
    entry: Entry,
    dir: File,
    files: Vec<Entry>,
}

struct Plan {
    mount: u64,
    session: Option<Entry>,
    socket: Option<Entry>,
    data: Option<Payloads>,
}

fn inspect(upper: &File) -> io::Result<Plan> {
    let mount = mount_id(upper)?;
    let owner = upper.metadata()?.uid();
    let mut plan = Plan {
        mount,
        session: None,
        socket: None,
        data: None,
    };
    for item in fs::read_dir(fd_path(upper))? {
        let name = item?.file_name();
        let (file, stat) = pin(upper, &name, mount)?;
        let entry = Entry::from_metadata(name.clone(), &stat);
        match name.as_bytes() {
            b".casfs-session" if stat.is_file() && stat.len() <= 4096 => plan.session = Some(entry),
            b".casfs-control.sock" if stat.file_type().is_socket() => plan.socket = Some(entry),
            b".casfs-data" if stat.is_dir() => {
                let mut files = Vec::new();
                for child in fs::read_dir(fd_path(&file))? {
                    let leaf = child?.file_name();
                    // A daemon can die after creating the private proposed
                    // replacement and before its synced edit is installed.
                    // This exact name is used only inside its leased upper.
                    let pending = leaf.as_bytes() == b"journal-pending";
                    if !payload_name(&leaf) && !pending {
                        return Err(invalid("unrecognized private payload name"));
                    }
                    let (_, info) = pin(&file, &leaf, mount)?;
                    if !info.is_file() {
                        return Err(invalid("private payload is not a regular file"));
                    }
                    if pending && (info.uid() != owner || info.mode() & 0o777 != 0o600
                        || info.nlink() != 1)
                    {
                        return Err(invalid("invalid private journal staging inode"));
                    }
                    files.push(Entry::from_metadata(leaf, &info));
                }
                plan.data = Some(Payloads {
                    entry,
                    dir: file,
                    files,
                });
            }
            _ => return Err(invalid("unrecognized upper entry or type")),
        }
    }
    Ok(plan)
}

/// Fully validate every entry without unlinking anything. The caller checks
/// the session record separately against the original kernel mount identity.
pub fn preflight_ephemeral(upper: &File) -> io::Result<()> {
    inspect(upper).map(drop)
}

/// Revalidate before cleanup, unlink recognized payloads and the socket,
/// and leave the session record for the caller's final identity check. A
/// retry accepts artifacts removed before an interrupted cleanup.
pub fn cleanup_ephemeral(upper: &File) -> io::Result<()> {
    let plan = inspect(upper)?;
    if let Some(session) = &plan.session {
        session.verify(upper, plan.mount)?;
    }
    if let Some(data) = plan.data {
        for file in data.files {
            data.entry.verify(upper, plan.mount)?;
            file.remove(&data.dir, plan.mount)?;
        }
        data.entry.remove(upper, plan.mount)?;
    }
    if let Some(socket) = plan.socket {
        socket.remove(upper, plan.mount)?;
    }
    Ok(())
}
