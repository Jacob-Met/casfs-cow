//! Bounded Linux inventory of explicit named trees. No payload is opened.
//! Per-root totals count a shared inode once within each root. The union and
//! per-device totals count it once across all roots. Directory, symlink and
//! other inode blocks are included. st_blocks cannot identify reflink-shared
//! extents, unlinked open inodes, or filesystem-internal allocations.
//!
//! This is a traversal of a live namespace. Quiesce or snapshot the backing
//! storage for comparable before/after observations. Capacity counters cover
//! the entire filesystem, including allocations made by unrelated users.
pub mod fiemap;
pub mod process;
mod space;

use crate::pinned;
use std::{
    collections::{BTreeMap, HashMap, HashSet}, ffi::{OsStr, OsString}, fs::{self, File, Metadata},
    io, os::unix::fs::MetadataExt, path::{Component, Path, PathBuf},
};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_roots: usize,
    /// Roots and enumerated child names across all traversals, including overlaps.
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_filesystems: usize,
    pub max_issues: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_roots: 256, max_entries: 1_048_576, max_depth: 256, max_filesystems: 128, max_issues: 256 }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Totals {
    pub inodes: u64,
    pub regular_files: u64,
    /// Sum of st_size over all unique named inodes, including directories.
    pub logical_bytes: u128,
    pub regular_logical_bytes: u128,
    pub blocks_512: u128,
    pub regular_blocks_512: u128,
}

impl Totals {
    pub fn allocated_bytes(&self) -> u128 { self.blocks_512 * 512 }
    pub fn regular_allocated_bytes(&self) -> u128 { self.regular_blocks_512 * 512 }

    fn account(&mut self, m: &Metadata) {
        self.inodes += 1;
        self.logical_bytes += u128::from(m.len());
        self.blocks_512 += u128::from(m.blocks());
        if m.is_file() {
            self.regular_files += 1;
            self.regular_logical_bytes += u128::from(m.len());
            self.regular_blocks_512 += u128::from(m.blocks());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Space {
    pub fragment_bytes: u64,
    pub total_bytes: u128,
    pub free_bytes: u128,
    pub available_bytes: u128,
}

#[derive(Debug)]
pub struct RootInventory {
    pub path: PathBuf,
    pub totals: Totals,
    pub by_device: BTreeMap<u64, Totals>,
    pub complete: bool,
}

#[derive(Debug)]
pub struct FilesystemInventory {
    pub device: u64,
    pub totals: Totals,
    /// Sampled on the first pinned inode observed on this device.
    pub before: Option<Space>,
    /// Sampled from the same descriptor after all requested roots were walked.
    pub after: Option<Space>,
}

#[derive(Debug)]
pub struct Issue {
    pub root: usize,
    pub path: PathBuf,
    pub operation: &'static str,
    pub kind: io::ErrorKind,
    pub errno: Option<i32>,
}

#[derive(Debug, Default)]
pub struct Inventory {
    /// Input order is retained. Children are visited in raw filename order.
    pub roots: Vec<RootInventory>,
    pub filesystems: BTreeMap<u64, FilesystemInventory>,
    pub union: Totals,
    /// Completeness of the named-inode walk and capacity samples. Exclusive
    /// ownership of physical extents is outside this measurement.
    pub complete: bool,
    pub entries_examined: usize,
    /// Always counts all gaps even when only the first max_issues are stored.
    pub issue_count: usize,
    pub issues: Vec<Issue>,
}

type Identity = (u64, u64);
#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp { size: u64, blocks: u64, links: u64, mode: u32, ctime: i64, nanos: i64 }
fn stamp(m: &Metadata) -> Stamp {
    Stamp { size:m.len(), blocks:m.blocks(), links:m.nlink(), mode:m.mode(), ctime:m.ctime(), nanos:m.ctime_nsec() }
}
fn gap(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

// Resolve every supplied component against a pinned directory. The final
// component may itself be a symlink; it is accounted as an inode.
fn root_file(path: &Path) -> io::Result<File> {
    if path.as_os_str().is_empty() { return Err(io::Error::from_raw_os_error(2)); }
    let mut file = pinned::pin(if path.is_absolute() { Path::new("/") } else { Path::new(".") })?;
    for component in path.components() {
        let name = match component {
            Component::Normal(name) => name,
            Component::ParentDir => OsStr::new(".."),
            Component::RootDir | Component::CurDir => continue,
            Component::Prefix(_) => return Err(gap("unsupported path prefix")),
        };
        if !file.metadata()?.is_dir() { return Err(io::Error::from_raw_os_error(20)); }
        file = pinned::pin(&pinned::fdpath(&file).join(name))?;
    }
    Ok(file)
}

struct Walker {
    limits: Limits,
    out: Inventory,
    global: HashMap<Identity, Stamp>,
    samples: BTreeMap<u64, (File, usize, PathBuf)>,
}

impl Walker {
    fn issue(&mut self, root: usize, path: &Path, op: &'static str, e: io::Error) {
        self.out.roots[root].complete = false;
        self.out.complete = false;
        self.out.issue_count += 1;
        if self.out.issues.len() < self.limits.max_issues {
            self.out.issues.push(Issue { root, path:path.to_path_buf(), operation:op, kind:e.kind(), errno:e.raw_os_error() });
        }
    }

    fn charge(&mut self, root: usize, path: &Path) -> bool {
        if self.out.entries_examined >= self.limits.max_entries {
            self.issue(root, path, "entry_limit", gap("entry budget exhausted"));
            return false;
        }
        self.out.entries_examined += 1;
        true
    }

    fn filesystem(&mut self, root: usize, path: &Path, file: &File, dev: u64) -> bool {
        if self.out.filesystems.contains_key(&dev) { return true; }
        if self.out.filesystems.len() >= self.limits.max_filesystems {
            self.issue(root, path, "filesystem_limit", gap("filesystem budget exhausted"));
            return false;
        }
        let before = match file.try_clone().and_then(|fd| {
            self.samples.insert(dev, (fd, root, path.to_path_buf()));
            space::sample(file)
        }) {
            Ok(space) => Some(space),
            Err(e) => { self.issue(root,path,"statvfs_before",e); None }
        };
        self.out.filesystems.insert(dev, FilesystemInventory{device:dev,totals:Totals::default(),before,after:None});
        true
    }

    fn names(&mut self, root: usize, path: &Path, file: &File) -> io::Result<Vec<OsString>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(pinned::fdpath(file))? {
            let name = entry?.file_name();
            if !self.charge(root, path) {
                // A prefix from readdir has no stable ordering. Discard it.
                return Ok(Vec::new());
            }
            names.push(name);
        }
        names.sort_unstable();
        Ok(names)
    }

    fn visit(&mut self, root: usize, path: &Path, file: File, depth: usize,
             seen: &mut HashSet<Identity>, ancestors: &mut HashSet<Identity>) {
        let m = match file.metadata() {
            Ok(m) => m,
            Err(e) => { self.issue(root,path,"fstat",e); return; }
        };
        let key = (m.dev(), m.ino());
        if !self.filesystem(root,path,&file,key.0) { return; }
        if seen.insert(key) {
            let row = &mut self.out.roots[root];
            row.totals.account(&m);
            row.by_device.entry(key.0).or_default().account(&m);
        }
        let observed = stamp(&m);
        if let Some(old) = self.global.get(&key) {
            if *old != observed { self.issue(root,path,"inode_changed",gap("inode changed between observations")); }
        } else {
            self.global.insert(key, observed);
            self.out.union.account(&m);
            self.out.filesystems.get_mut(&key.0).expect("registered device").totals.account(&m);
        }
        if !m.is_dir() { return; }
        if !ancestors.insert(key) {
            self.issue(root,path,"directory_cycle",gap("directory repeats on this ancestry"));
            return;
        }
        match self.names(root,path,&file) {
            Ok(names) if depth == self.limits.max_depth && !names.is_empty() => {
                self.issue(root,path,"depth_limit",gap("directory depth budget exhausted"));
            }
            Ok(names) => {
                let parent = pinned::fdpath(&file);
                for name in names {
                    let child = path.join(&name);
                    match pinned::pin(&parent.join(name)) {
                        Ok(pin) => self.visit(root,&child,pin,depth+1,seen,ancestors),
                        Err(e) => self.issue(root,&child,"pin_entry",e),
                    }
                }
            }
            Err(e) => self.issue(root,path,"read_directory",e),
        }
        ancestors.remove(&key);
        match file.metadata() {
            Ok(after) if stamp(&after) == observed => {}
            Ok(_) => self.issue(root,path,"directory_changed",gap("directory changed during traversal")),
            Err(e) => self.issue(root,path,"recheck_directory",e),
        }
    }
}

/// Returns partial measured totals and recorded gaps for inaccessible names
/// or exhausted walk budgets. Invalid limits are rejected before any access.
/// Call this separately before and after a workload for its per-device capacity snapshots.
pub fn inventory(roots: &[PathBuf], limits: Limits) -> io::Result<Inventory> {
    if roots.is_empty() || roots.len() > limits.max_roots || limits.max_depth > 256 || limits.max_filesystems > 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "physical inventory limits exceeded"));
    }
    let mut walk = Walker { limits, out:Inventory{complete:true,..Default::default()},
        global:HashMap::new(), samples:BTreeMap::new() };
    for (i,path) in roots.iter().enumerate() {
        walk.out.roots.push(RootInventory { path:path.clone(),totals:Totals::default(),by_device:BTreeMap::new(),complete:true });
        if !walk.charge(i,path) { continue; }
        match root_file(path) {
            Ok(file) => walk.visit(i,path,file,0,&mut HashSet::new(),&mut HashSet::new()),
            Err(e) => walk.issue(i,path,"pin_root",e),
        }
    }
    for (dev,(file,root,path)) in std::mem::take(&mut walk.samples) {
        match space::sample(&file) {
            Ok(space) => walk.out.filesystems.get_mut(&dev).expect("registered device").after = Some(space),
            Err(e) => walk.issue(root,&path,"statvfs_after",e),
        }
    }
    for root in &mut walk.out.roots {
        if root.by_device.keys().any(|d| {
            let fs = &walk.out.filesystems[d];
            fs.before.is_none() || fs.after.is_none()
        }) { root.complete = false; }
    }
    Ok(walk.out)
}
