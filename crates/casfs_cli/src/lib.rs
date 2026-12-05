//! Offline inspection and restoration of flat SHA-256 stores on Linux.
//! Quiesce writers for a coherent inventory. The source and destination parent
//! must be trusted local directories. Reads follow the filesystem's atime policy.
pub mod diff;
pub mod gc;
pub mod lifecycle;
pub mod merge;
pub mod overlay;
pub mod refs;
pub mod replay;
pub mod store_format;

use casfs_core::{pack::{PackReader, PACK_DIRECTORY}, ObjectId, Store};
use std::{
    collections::{BTreeMap, HashSet},
    ffi::{OsStr, OsString},
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, ErrorKind},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Verified,
    Missing,
    Corrupt,
    Surplus,
    Unexpected,
    Temporary,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
            Self::Surplus => "surplus",
            Self::Unexpected => "unexpected",
            Self::Temporary => "temporary",
        }
    }
}

/// Linux lstat data for the entry itself. Blocks counts 512-byte units.
/// Count each (dev, ino) only once when summing backing storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub bytes: u64,
    pub dev: u64,
    pub ino: u64,
    pub blocks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: OsString,
    pub kind: Kind,
    pub stat: Option<Stat>,
}

#[derive(Debug, Default)]
pub struct Report {
    /// Sorted by raw Unix filename, including non-UTF-8 names.
    pub entries: Vec<Entry>,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.entries
            .iter()
            .all(|entry| entry.kind == Kind::Verified)
    }
}

fn store_directory(path: &Path) -> io::Result<PathBuf> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "expected a store directory",
        ));
    }
    path.canonicalize()
}

fn object_id(name: &OsStr) -> Option<ObjectId> {
    name.to_str()?.parse().ok()
}

fn temporary_name(name: &OsStr) -> bool {
    let parts = name
        .to_str()
        .and_then(|n| n.strip_prefix(".put-"))
        .and_then(|suffix| suffix.split_once('-'));
    match parts {
        Some((pid, sequence)) => [pid, sequence]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())),
        None => false,
    }
}

fn stat(meta: &fs::Metadata) -> Stat {
    Stat { bytes: meta.len(), dev: meta.dev(), ino: meta.ino(), blocks: meta.blocks() }
}

fn checked_kind(result: io::Result<u64>, id: ObjectId, expected: Option<&HashSet<ObjectId>>) -> io::Result<Kind> {
    match result {
        Ok(_) if expected.is_some_and(|set| !set.contains(&id)) => Ok(Kind::Surplus),
        Ok(_) => Ok(Kind::Verified),
        Err(e) if e.kind() == ErrorKind::InvalidData => Ok(Kind::Corrupt),
        Err(e) => Err(e),
    }
}

fn scan_packs(path: &Path, expected: Option<&HashSet<ObjectId>>, objects: &mut BTreeMap<ObjectId, Entry>, entries: &mut Vec<Entry>) -> io::Result<()> {
    for row in fs::read_dir(path)? {
        let row = row?;
        let name = row.file_name();
        let meta = fs::symlink_metadata(row.path())?;
        let kind = if object_id(&name).is_some() && meta.is_file() {
            match PackReader::open_managed(&row.path(), usize::MAX) {
                Ok(Some(pack)) => {
                    for id in pack.ids() {
                        let checked = checked_kind(pack.verify(id), id, expected)?;
                        let entry = objects.entry(id).or_insert_with(|| Entry { name: id.to_string().into(), kind: checked, stat: None });
                        if checked == Kind::Corrupt { entry.kind = checked; }
                    }
                    Kind::Verified
                }
                Ok(None) => return Err(io::Error::other("pack index exceeds address space")),
                Err(e) if matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof) => Kind::Corrupt,
                Err(e) => return Err(e),
            }
        } else if meta.is_file() && name.to_str().is_some_and(|s| s.starts_with(".pack-")) {
            Kind::Temporary
        } else {
            Kind::Unexpected
        };
        entries.push(Entry { name: Path::new(PACK_DIRECTORY).join(name).into_os_string(), kind, stat: Some(stat(&meta)) });
    }
    Ok(())
}

/// Verify all canonical objects and inventory every other entry with lstat.
/// Without an expected set, only missing/surplus checks are skipped.
/// A canonical name with a bad hash or non-regular type is corrupt, even if
/// surplus. Filesystem access errors propagate so an incomplete walk fails.
pub fn fsck(root: &Path, expected: Option<&HashSet<ObjectId>>) -> io::Result<Report> {
    let root = store_directory(root)?;
    let store = Store::open(&root)?;
    let mut objects = BTreeMap::new();
    let mut entries = Vec::new();
    for child in fs::read_dir(root)? {
        let child = child?;
        let name = child.file_name();
        let meta = fs::symlink_metadata(child.path())?;
        let kind = if let Some(id) = object_id(&name) {
            let kind = if meta.is_file() { checked_kind(store.verify(id), id, expected)? } else { Kind::Corrupt };
            let entry = objects.entry(id).or_insert(Entry { name, kind, stat: None });
            if kind == Kind::Corrupt { entry.kind = kind; }
            entry.stat = Some(stat(&meta));
            continue;
        } else if name == PACK_DIRECTORY && meta.is_dir() {
            scan_packs(&child.path(), expected, &mut objects, &mut entries)?;
            Kind::Verified
        } else if meta.is_file() && temporary_name(&name) {
            Kind::Temporary
        } else {
            Kind::Unexpected
        };
        entries.push(Entry { name, kind, stat: Some(stat(&meta)) });
    }
    if let Some(wanted) = expected {
        entries.extend(wanted.iter().filter(|id| !objects.contains_key(id)).map(|id| Entry {
            name: id.to_string().into(), kind: Kind::Missing, stat: None,
        }));
    }
    entries.extend(objects.into_values());
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(Report { entries })
}

struct NewDirectory {
    path: PathBuf,
    created: Vec<PathBuf>,
    complete: bool,
}

impl Drop for NewDirectory {
    fn drop(&mut self) {
        if !self.complete {
            for path in self.created.iter().rev() {
                let _ = fs::remove_file(path);
            }
            // Never recursively delete entries created by another caller.
            let _ = fs::remove_dir(&self.path);
        }
    }
}

/// Restore verified immutable object bytes into a newly created private store.
/// An expected set selects exactly the objects to recover. Unrelated debris
/// stays in the source. A missing or corrupt selected object fails the walk.
/// The destination is durable on success. Process death may leave a partial
/// private destination, which later invocations will refuse to overwrite.
pub fn restore(
    source: &Path,
    dest: &Path,
    expected: Option<&HashSet<ObjectId>>,
) -> io::Result<u64> {
    let source = store_directory(source)?;
    let name = dest.file_name().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "destination requires a new directory name",
        )
    })?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize()?;
    if parent.starts_with(&source) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "destination inside source store",
        ));
    }
    let dst = parent.join(name);
    let store = Store::open(&source)?;
    let selected: Vec<ObjectId> = match expected {
        Some(ids) => ids.iter().copied().collect(),
        None => {
            let mut ids: HashSet<_> = store.packed_ids()?.into_iter().collect();
            for child in fs::read_dir(&source)? {
                if let Some(id) = object_id(&child?.file_name()) {
                    ids.insert(id);
                }
            }
            ids.into_iter().collect()
        }
    };
    DirBuilder::new().mode(0o700).create(&dst)?;
    let mut pending = NewDirectory {
        path: dst,
        created: Vec::new(),
        complete: false,
    };
    for id in selected {
        let name = id.to_string();
        let path = pending.path.join(name);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        pending.created.push(path);
        store.get_to(id, &mut output)?;
        output.set_permissions(Permissions::from_mode(0o400))?;
        output.sync_all()?;
    }
    File::open(&pending.path)?.sync_all()?;
    File::open(parent)?.sync_all()?;
    pending.complete = true;
    Ok(pending.created.len() as u64)
}
