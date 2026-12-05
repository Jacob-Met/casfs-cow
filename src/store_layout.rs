//! On-disk layout shared by the packaged manager and the public runtime.
use casfs_core::Store;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
pub const FORMAT: &[u8] = casfs_cli::store_format::LEGACY;
fn invalid(s: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, s)
}
pub fn dir(p: &Path) -> io::Result<()> {
    if fs::symlink_metadata(p)?.is_dir() {
        Ok(())
    } else {
        Err(invalid("real directory required"))
    }
}
pub fn sync(p: &Path) -> io::Result<()> {
    File::open(p)?.sync_all()
}
pub fn parent(p: &Path) -> &Path {
    p.parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub fn layout(p: &Path) -> io::Result<PathBuf> {
    dir(p)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(0x20800)
        .open(p.join("FORMAT"))?;
    if !f.metadata()?.is_file() {
        return Err(invalid("regular FORMAT required"));
    }
    let mut b = Vec::new();
    f.take(128).read_to_end(&mut b)?;
    if !casfs_cli::store_format::supported(&b) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "unsupported store format",
        ));
    }
    let o = p.join("objects");
    dir(&o)?;
    Ok(o)
}
pub fn init(p: &Path) -> io::Result<()> {
    let created = match fs::DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e),
    };
    dir(p)?;
    if !created && fs::read_dir(p)?.next().is_some() {
        return layout(p).map(|_| ());
    }
    let o = p.join("objects");
    fs::DirBuilder::new().mode(0o700).create(&o)?;
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(p.join("FORMAT"))?;
    f.write_all(FORMAT)?;
    f.sync_all()?;
    sync(&o)?;
    sync(p)?;
    sync(parent(p))
}
pub fn open(root: &Path) -> io::Result<Store> {
    init(root)?;
    Store::open(layout(root)?)
}
