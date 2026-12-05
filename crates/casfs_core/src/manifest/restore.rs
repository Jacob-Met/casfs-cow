use super::{linux, *};
use crate::TEMP;
use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::PathBuf,
    sync::atomic::Ordering,
};

fn set_mode(path: &Path, mode: u16) -> io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(mode.into()))?;
    if fs::metadata(path)?.permissions().mode() & 0o7777 != u32::from(mode) {
        return Err(invalid("filesystem did not preserve mode"));
    }
    Ok(())
}

pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    // Caller umask may clear owner bits; inherited setgid may add another bit.
    set_mode(path, 0o700)
}

// This directory is private until publication. Anchor every component walk to
// descriptors to avoid pathname length growth and never traverse a symlink.
fn entry_parent(base: &File, raw: &[u8]) -> io::Result<(File, PathBuf)> {
    let mut parent = base.try_clone()?;
    let mut components = raw.split(|&b| b == b'/').peekable();
    while let Some(part) = components.next() {
        let child = linux::fdpath(&parent).join(OsStr::from_bytes(part));
        if components.peek().is_none() {
            return Ok((parent, child));
        }
        parent = linux::pin(&child)?;
        if !parent.metadata()?.is_dir() {
            return Err(invalid("expected staging directory"));
        }
    }
    Err(invalid("empty staging path"))
}

fn clear_directory(dir: &File) -> io::Result<()> {
    let anchored = linux::fdpath(dir);
    set_mode(&anchored, 0o700)?;
    for entry in fs::read_dir(&anchored)? {
        let path = anchored.join(entry?.file_name());
        if fs::symlink_metadata(&path)?.is_dir() {
            let child = linux::pin(&path)?;
            clear_directory(&child)?;
            fs::remove_dir(&path)?;
        } else {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

struct Stage {
    path: PathBuf,
    fd: File,
}

impl Stage {
    fn new(parent: &File, destination: &OsStr) -> io::Result<Self> {
        loop {
            let serial = TEMP.fetch_add(1, Ordering::Relaxed);
            let name = format!(".casfs-checkout-{}-{}", std::process::id(), serial);
            if destination == OsStr::new(&name) {
                continue;
            }
            let path = linux::fdpath(parent).join(name);
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
            let fd = match linux::pin(&path) {
                Ok(fd) => fd,
                Err(e) => {
                    let _ = fs::remove_dir(path);
                    return Err(e);
                }
            };
            let stage = Self { path, fd };
            set_mode(&linux::fdpath(&stage.fd), 0o700)?;
            return Ok(stage);
        }
    }

    fn clean(&self) -> io::Result<()> {
        clear_directory(&self.fd)?;
        fs::remove_dir(&self.path)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = self.clean();
    }
}

pub(super) fn restore(manifest: &Manifest, store: &Store, dest: &Path) -> io::Result<()> {
    restore_with(manifest, store, dest, |id, file| store.get_to(id, file).map(|_| ()))
}

/// The caller supplies file contents; all staging, alias, mode and xattr handling is shared.
pub(crate) fn restore_with(
    manifest: &Manifest, store: &Store, dest: &Path,
    mut write_regular: impl FnMut(ObjectId, &mut File) -> io::Result<()>,
) -> io::Result<()> {
    checkout_new(store, dest, |_, root| {
        for entry in &manifest.entries {
            let (_parent, path) = entry_parent(root, &entry.path)?;
            match &entry.kind {
                EntryKind::Directory { .. } => private_dir(&path)?,
                EntryKind::Regular { id, mode } => {
                    create_regular(&path, *mode, manifest.xattrs.get(&entry.path), |file| {
                        write_regular(*id, file)
                    })?;
                }
                EntryKind::Symlink { target, .. } => symlink(OsStr::from_bytes(target), &path)?,
                EntryKind::Alias { primary } => {
                    let (_from_parent, from) = entry_parent(root, &manifest.entries[*primary].path)?;
                    // Linux link(2) links the symlink inode itself.
                    fs::hard_link(from, path)?;
                }
            }
        }
        for entry in manifest.entries.iter().rev() {
            if let EntryKind::Directory { mode } = entry.kind {
                let (_parent, path) = entry_parent(root, &entry.path)?;
                finish_directory(&path, mode, manifest.xattrs.get(&entry.path))?;
            }
        }
        finish_directory(&linux::fdpath(root), manifest.root_mode, manifest.xattrs.get(&[][..]))
    })
}

/// Build against descriptors in a private staging directory. The returned
/// value is acknowledged only after a successful no-replace publication.
pub(crate) fn checkout_new<T>(
    store: &Store, dest: &Path, build: impl FnOnce(&File, &File) -> io::Result<T>,
) -> io::Result<T> {
    let name = dest
        .file_name()
        .ok_or_else(|| invalid("expected new directory name"))?;
    let parent = linux::dir(
        dest.parent()
            .ok_or_else(|| invalid("missing destination parent"))?,
    )?;
    if fs::read_link(linux::fdpath(&parent))?.starts_with(&store.root) {
        return Err(invalid("checkout destination is inside CAS"));
    }
    match fs::symlink_metadata(linux::fdpath(&parent).join(name)) {
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let stage = Stage::new(&parent, name)?;
    let root_path = linux::fdpath(&stage.fd).join("tree");
    private_dir(&root_path)?;
    let root = linux::pin(&root_path)?;
    let result = build(&stage.fd, &root)?;
    linux::publish(&stage.fd, &parent, name)?;
    Ok(result)
}

pub(crate) fn create_regular(
    path: &Path, mode: u16, attrs: Option<&UserXattrs>,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    write(&mut file)?;
    if let Some(attrs) = attrs {
        // A restrictive umask may clear owner write, which Linux checks for user xattrs.
        file.set_permissions(Permissions::from_mode(0o600))?;
        native_xattrs::write(&file, attrs)?;
    }
    set_mode(path, mode)
}

pub(crate) fn finish_directory(path: &Path, mode: u16, attrs: Option<&UserXattrs>) -> io::Result<()> {
    if let Some(attrs) = attrs {
        native_xattrs::write(&File::open(path)?, attrs)?;
    }
    set_mode(path, mode)
}
