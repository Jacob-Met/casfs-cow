//! Independent observation through Linux directory entries and open file descriptions.
//! This module neither imports nor decodes a CAS manifest.
use casfs_core::ObjectId;
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    fmt::Write,
    fs::{self, File, Metadata},
    io::{self, ErrorKind},
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
enum Key {
    Path(PathBuf),
    Handle(u32),
}

impl Key {
    fn label(&self) -> String {
        match self {
            Self::Handle(id) => format!("handle:{id}"),
            Self::Path(p) => {
                let mut out = String::from("path_hex:");
                for byte in p.as_os_str().as_bytes() {
                    write!(&mut out, "{byte:02x}").unwrap();
                }
                out
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Content {
    Directory,
    Regular { len: u64, chunks: Vec<ObjectId> },
    Symlink(OsString),
}

#[derive(Debug, PartialEq, Eq)]
struct Node {
    mode: u32,
    links: Option<u64>,
    group: Key,
    content: Content,
}

#[derive(Default)]
pub(super) struct Snapshot(BTreeMap<Key, Node>);

fn regular(file: &File, meta: &Metadata) -> io::Result<Content> {
    let mut buf = vec![0; 64 * 1024];
    let mut chunks = Vec::new();
    let mut offset = 0;
    while offset < meta.len() {
        let len = (meta.len() - offset).min(buf.len() as u64) as usize;
        file.read_exact_at(&mut buf[..len], offset)?;
        chunks.push(ObjectId::of(&buf[..len]));
        offset += len as u64;
    }
    Ok(Content::Regular {
        len: meta.len(),
        chunks,
    })
}

impl Snapshot {
    pub(super) fn read(root: &Path, handles: &BTreeMap<u32, File>) -> io::Result<Self> {
        let mut names = Vec::new();
        let mut pending = vec![PathBuf::new()];
        while let Some(relative) = pending.pop() {
            let path = root.join(&relative);
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                for child in fs::read_dir(&path)? {
                    pending.push(relative.join(child?.file_name()));
                }
            }
            names.push((relative, meta));
        }
        names.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        // The first sorted pathname, then lowest handle ID, names the equivalence
        // class. Device/inode numbers identify aliases inside this one snapshot.
        let mut groups = HashMap::new();
        let mut nodes = BTreeMap::new();
        let mut insert = |key: Key, meta: Metadata, content: Content| {
            let group = groups
                .entry((meta.dev(), meta.ino()))
                .or_insert_with(|| key.clone())
                .clone();
            nodes.insert(
                key,
                Node {
                    mode: meta.mode() & 0o7777,
                    links: if meta.is_dir() {
                        None
                    } else {
                        Some(meta.nlink())
                    },
                    group,
                    content,
                },
            );
        };
        for (name, meta) in names {
            let path = root.join(&name);
            let data = if meta.is_dir() {
                Content::Directory
            } else if meta.is_file() {
                regular(&File::open(path)?, &meta)?
            } else if meta.file_type().is_symlink() {
                Content::Symlink(fs::read_link(path)?.into_os_string())
            } else {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "unsupported native entry type",
                ));
            };
            insert(Key::Path(name), meta, data);
        }
        for (&id, file) in handles {
            let meta = file.metadata()?;
            let data = regular(file, &meta)?;
            insert(Key::Handle(id), meta, data);
        }
        Ok(Self(nodes))
    }

    pub(super) fn difference(&self, other: &Self) -> Option<String> {
        for (key, a) in &self.0 {
            let b = match other.0.get(key) {
                Some(b) => b,
                None => return Some(format!("{} absent", key.label())),
            };
            let field = if a.mode != b.mode {
                "mode"
            } else if a.links != b.links {
                "link count"
            } else if a.group != b.group {
                "alias identity"
            } else if a.content != b.content {
                "type, bytes or symlink target"
            } else {
                continue;
            };
            return Some(format!("{} {field} differs", key.label()));
        }
        other
            .0
            .keys()
            .find(|key| !self.0.contains_key(*key))
            .map(|key| format!("{} unexpected", key.label()))
    }
}
