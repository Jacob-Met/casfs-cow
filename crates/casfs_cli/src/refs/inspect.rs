//! Bounded observation of cooperating reference publishers. No locks, journals
//! or mirrors are ever created or repaired by inspection.
use super::*;
use crate::diff::hex;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt::Write as FmtWrite,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
};

const MAX_NAMES: usize = 8192;
const MAX_FRAMES: u64 = 131072;

#[derive(Debug, Default)]
pub struct RefStatus {
    pub name: String,
    pub head: Option<ObjectId>,
    pub mirror: Option<ObjectId>,
    pub sealed: Vec<ObjectId>,
    pub sequence: Option<u64>,
    pub trailing_bytes: u64,
    pub issues: Vec<String>,
}
impl RefStatus {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty() && self.trailing_bytes == 0 && self.head == self.mirror
    }
    fn flag(&mut self, issue: &str) {
        self.issues.push(issue.to_owned());
    }
}

#[derive(Debug)]
pub struct RefDiagnostics {
    pub refs: Vec<RefStatus>,
    pub unexpected: Vec<Vec<u8>>,
    pub complete: bool,
    pub issues: Vec<String>,
}
impl Default for RefDiagnostics {
    fn default() -> Self {
        Self {
            refs: Vec::new(),
            unexpected: Vec::new(),
            complete: true,
            issues: Vec::new(),
        }
    }
}

#[derive(Eq, PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    mode: u32,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl Stamp {
    fn new(m: fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
    fn regular(&self) -> bool {
        self.mode & 0o170000 == 0o100000
    }
}
type Inventory = BTreeMap<OsString, Stamp>;
fn inventory(d: &RefDirectory) -> io::Result<Option<Inventory>> {
    let mut names = BTreeMap::new();
    for entry in fs::read_dir(&d.anchor)? {
        if names.len() >= MAX_NAMES {
            return Ok(None);
        }
        let entry = entry?;
        names.insert(
            entry.file_name(),
            Stamp::new(fs::symlink_metadata(entry.path())?),
        );
    }
    Ok(Some(names))
}

fn inspect_one(d: &RefDirectory, name: &str, seen: &Inventory, budget: &mut u64) -> RefStatus {
    let mut row = RefStatus {
        name: name.to_owned(),
        ..Default::default()
    };
    let lock_name = OsString::from(format!(".lock-{name}"));
    let journal_name = OsString::from(format!(".journal-{name}"));
    let _lock = if let Some(st) = seen.get(&lock_name) {
        if !st.regular() {
            row.flag("invalid_lock");
            return row;
        }
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | NONBLOCK)
            .open(d.anchor.join(&lock_name))
        {
            Ok(f) => f,
            Err(_) => {
                row.flag("unreadable_lock");
                return row;
            }
        };
        if !file
            .metadata()
            .is_ok_and(|m| m.dev() == st.dev && m.ino() == st.ino)
        {
            row.flag("replaced_lock");
            return row;
        }
        // SAFETY: file lives through inspection. LOCK_SH | LOCK_NB.
        if unsafe { flock(file.as_raw_fd(), 1 | 4) } != 0 {
            let e = io::Error::last_os_error();
            row.flag(if e.kind() == ErrorKind::WouldBlock {
                "busy"
            } else {
                "lock_unavailable"
            });
            return row;
        }
        Some(file)
    } else {
        None
    };
    if seen
        .get(std::ffi::OsStr::new(name))
        .is_some_and(|s| !s.regular())
    {
        row.flag("invalid_mirror");
    } else {
        match d.current(name) {
            Ok(value) => row.mirror = value,
            Err(_) => row.flag("unreadable_mirror"),
        }
    }
    let Some(st) = seen.get(&journal_name) else {
        row.head = row.mirror;
        row.flag(if row.mirror.is_some() {
            "legacy_unsealed"
        } else {
            "no_ref_record"
        });
        return row;
    };
    if _lock.is_none() {
        row.flag("missing_journal_lock");
    }
    if !st.regular() {
        row.flag("invalid_journal_type");
        return row;
    }
    let frames = journal::frame_count(st.len);
    if frames > *budget {
        row.flag("journal_frame_limit");
        return row;
    }
    *budget -= frames;
    let mut values = Vec::new();
    match journal::Journal::open(d, name, false, frames, |v| {
        if let Some(id) = v {
            values.push(id);
        }
    }) {
        Ok(Some(j)) => {
            row.head = j.root;
            row.sequence = Some(j.sequence);
            row.trailing_bytes = j.tail;
            row.sealed = values;
            if row.trailing_bytes != 0 {
                row.flag("unsealed_tail");
            }
            if row.head != row.mirror {
                row.flag("mirror_mismatch");
            }
        }
        Ok(None) => row.flag("journal_disappeared"),
        Err(_) => row.flag("unreadable_or_invalid_journal"),
    }
    row
}

fn named_inventory(directory: &RefDirectory, name: &str) -> io::Result<Inventory> {
    let mut inventory = Inventory::new();
    for filename in [
        name.to_owned(),
        format!(".lock-{name}"),
        format!(".journal-{name}"),
    ] {
        match fs::symlink_metadata(directory.anchor.join(&filename)) {
            Ok(metadata) => {
                inventory.insert(filename.into(), Stamp::new(metadata));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(inventory)
}

fn same_directory(directory: &RefDirectory, path: &Path) -> io::Result<bool> {
    let pin = directory.directory.metadata()?;
    Ok(fs::symlink_metadata(path).is_ok_and(|m| m.dev() == pin.dev() && m.ino() == pin.ino()))
}

/// Observe exactly one named reference. An unrelated legacy mirror, busy
/// publisher or pending temp file does not invalidate this point observation.
pub fn inspect_ref(path: &Path, name: &str) -> io::Result<RefStatus> {
    validate_name(name)?;
    let directory = RefDirectory::open(path)?;
    let before = named_inventory(&directory, name)?;
    let mut budget = MAX_FRAMES;
    let mut row = inspect_one(&directory, name, &before, &mut budget);
    if named_inventory(&directory, name)? != before || !same_directory(&directory, path)? {
        row.flag("reference_changed");
    }
    Ok(row)
}

pub fn inspect_refs(path: &Path) -> io::Result<RefDiagnostics> {
    let mut report = RefDiagnostics::default();
    let directory = match RefDirectory::open(path) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(report),
        Err(e) => return Err(e),
    };
    let before = match inventory(&directory) {
        Ok(Some(v)) => v,
        Ok(None) => {
            report.complete = false;
            report.issues.push("directory_name_limit".into());
            return Ok(report);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            report.complete = false;
            report.issues.push("directory_changed".into());
            return Ok(report);
        }
        Err(e) => return Err(e),
    };
    let mut names = BTreeSet::new();
    for key in before.keys() {
        let name = key.to_str().map(|s| {
            s.strip_prefix(".journal-")
                .or_else(|| s.strip_prefix(".lock-"))
                .unwrap_or(s)
        });
        match name.filter(|s| validate_name(s).is_ok()) {
            Some(n) => {
                names.insert(n);
            }
            None => report.unexpected.push(key.as_bytes().to_vec()),
        }
    }
    let mut budget = MAX_FRAMES;
    for name in names {
        report
            .refs
            .push(inspect_one(&directory, name, &before, &mut budget));
    }
    let stable = match inventory(&directory) {
        Ok(Some(v)) => v == before,
        _ => false,
    };
    if !stable || !same_directory(&directory, path)? {
        report.issues.push("directory_changed".into());
    }
    report.complete = report.issues.is_empty()
        && report.unexpected.is_empty()
        && report.refs.iter().all(RefStatus::is_clean);
    Ok(report)
}

fn json_id(value: Option<ObjectId>) -> String {
    value
        .map(|v| format!(r#""{v}""#))
        .unwrap_or_else(|| "null".into())
}

// All words accepted here are validated ref names, digests or internal issue codes.
fn words<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::from("[");
    for (i, word) in values.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(word);
        out.push('"');
    }
    out.push(']');
    out
}

impl RefDiagnostics {
    pub fn is_clean(&self) -> bool {
        self.complete
            && self.issues.is_empty()
            && self.unexpected.is_empty()
            && self.refs.iter().all(RefStatus::is_clean)
    }
    pub fn json(&self) -> String {
        let mut out = format!(
            r#"{{"complete":{},"issues":{},"refs":["#,
            self.complete,
            words(self.issues.iter().map(String::as_str))
        );
        for (i, r) in self.refs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let sealed: Vec<_> = r.sealed.iter().map(ToString::to_string).collect();
            write!(out,r#"{{"name":"{}","head":{},"mirror":{},"sequence":{},"trailing_bytes":{},"sealed":{},"issues":{}}}"#,
                r.name,json_id(r.head),json_id(r.mirror),r.sequence.map(|x|x.to_string()).unwrap_or_else(||"null".into()),
                r.trailing_bytes,words(sealed.iter().map(String::as_str)),words(r.issues.iter().map(String::as_str))).unwrap();
        }
        let names: Vec<_> = self.unexpected.iter().map(|p| hex(p)).collect();
        write!(
            out,
            r#"],"unexpected_hex":{}}}"#,
            words(names.iter().map(String::as_str))
        )
        .unwrap();
        out
    }
}
