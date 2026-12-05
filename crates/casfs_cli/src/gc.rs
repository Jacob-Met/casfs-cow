//! Cooperative collection of loose objects with durable and live roots.
mod packs;
pub mod runtime;
use casfs_core::{closure, pack::fastcdc::ChunkLimits, ObjectId, Store};
use std::{collections::{BTreeSet, HashSet}, ffi::OsString,
    fs::{self, DirBuilder, File, Metadata, OpenOptions}, io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt}},
    path::{Path, PathBuf}};
const NOFOLLOW: i32 = 0x20000;
const DIRECTORY: i32 = 0x10000;
const NONBLOCK: i32 = 0x800;
extern "C" { fn flock(fd: i32, operation: i32) -> i32; fn geteuid() -> u32; }
fn invalid(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }
fn exclusive(file: &File) -> io::Result<()> {
    if unsafe { flock(file.as_raw_fd(), 2 | 4) } == 0 { Ok(()) }
    else { Err(io::Error::last_os_error()) }
}
fn owned(stat: &Metadata) -> bool { stat.uid() == unsafe { geteuid() } && stat.mode() & 0o077 == 0 }
struct Directory(File);
impl Directory {
    fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).custom_flags(DIRECTORY | NOFOLLOW).open(path)?;
        let stat = file.metadata()?;
        if !stat.is_dir() || stat.uid() != unsafe { geteuid() } || stat.mode() & 0o022 != 0 {
            return Err(invalid("owned directory must be writable only by its owner"));
        }
        Ok(Self(file))
    }
    fn path(&self) -> PathBuf { PathBuf::from(format!("/proc/self/fd/{}/.", self.0.as_raw_fd())) }
}
fn pins(root: &Directory, create: bool) -> io::Result<Option<Directory>> {
    let path = root.path().join(".gc-pins");
    if create {
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => root.0.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    match Directory::open(&path) {
        Ok(directory) if owned(&directory.0.metadata()?) => Ok(Some(directory)),
        Ok(_) => Err(invalid("private live root directory required")),
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
fn format(root: &Directory) -> io::Result<bool> {
    let file = OpenOptions::new().read(true).custom_flags(NOFOLLOW | NONBLOCK)
        .open(root.path().join("FORMAT"))?;
    let stat = file.metadata()?;
    if !stat.is_file() || !owned(&stat) { return Err(invalid("invalid store format file")); }
    let mut bytes = Vec::new();
    file.take(128).read_to_end(&mut bytes)?;
    if !crate::store_format::supported(&bytes) { return Err(invalid("unsupported store format")); }
    Ok(bytes == crate::store_format::TYPED_PAGED_REFS)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Root { Manifest(ObjectId), Paged(ObjectId), Chunks(ObjectId), ChunkedGeneration(ObjectId), TypedPaged(ObjectId) }
impl Root {
    fn encode(self) -> String {
        let (kind, id) = match self { Self::Manifest(id) => ("v1", id),
            Self::Paged(id) => ("paged", id), Self::Chunks(id) => ("chunks", id),
            Self::ChunkedGeneration(id) => ("chunked", id), Self::TypedPaged(id) => ("typed-paged", id) };
        format!("CASFSPIN1\n{kind}\n{id}\n")
    }
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("invalid live root encoding"))?;
        let fields: Vec<_> = text.split('\n').collect();
        if fields.len() != 4 || fields[0] != "CASFSPIN1" || !fields[3].is_empty() {
            return Err(invalid("invalid live root record"));
        }
        let id: ObjectId = fields[2].parse()?;
        if id.to_string() != fields[2] { return Err(invalid("noncanonical live root")); }
        match fields[1] { "v1" => Ok(Self::Manifest(id)), "paged" => Ok(Self::Paged(id)),
            "chunks" => Ok(Self::Chunks(id)), "chunked" => Ok(Self::ChunkedGeneration(id)),
            "typed-paged" => Ok(Self::TypedPaged(id)),
            _ => Err(invalid("unknown live root type")) }
    }
}
/// Hold until the mount and all callbacks stop. The persistent pin lock protects
/// roots without making mounted readers hold the global mutation barrier.
/// A read-only source retains the shared barrier instead when registration is
/// denied, so collection reports busy until that reader stops.
pub struct LivePin { file: File, registration: Option<(Directory, OsString)> }
impl Drop for LivePin {
    fn drop(&mut self) {
        let Some((directory, name)) = &self.registration else { return; };
        let path = directory.path().join(name);
        if let (Ok(held), Ok(named)) = (self.file.metadata(), fs::symlink_metadata(&path)) {
            if same(&held, &named) {
                let _ = fs::remove_file(path);
                let _ = directory.0.sync_all();
            }
        }
    }
}
impl LivePin {
    pub fn new(path: &Path, store: &Store, root: Root) -> io::Result<Self> {
        let mutation = store.mutation_lease()?;
        let directory = Directory::open(path)?;
        format(&directory)?;
        let objects = Directory::open(&directory.path().join("objects"))?;
        let held = mutation.metadata()?;
        let actual = objects.0.metadata()?;
        if (held.dev(), held.ino()) != (actual.dev(), actual.ino()) {
            return Err(invalid("live root store identity changed"));
        }
        let pins = match pins(&directory, true) {
            Ok(pins) => pins.expect("created pin directory"),
            Err(error) if matches!(error.raw_os_error(), Some(13 | 30)) => {
                return Ok(Self { file: mutation, registration: None });
            },
            Err(error) => return Err(error),
        };
        for _ in 0..16 {
            let mut nonce = [0u8; 16];
            File::open("/dev/urandom")?.read_exact(&mut nonce)?;
            let suffix: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
            let name = OsString::from(format!("mount-{suffix}"));
            let file = match OpenOptions::new().read(true).write(true).create_new(true)
                .mode(0o600).custom_flags(NOFOLLOW).open(pins.path().join(&name)) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) if matches!(error.raw_os_error(), Some(13 | 30)) => {
                    return Ok(Self { file: mutation, registration: None });
                },
                Err(error) => return Err(error),
            };
            exclusive(&file)?;
            let mut pin = Self { file, registration: Some((pins, name)) };
            pin.file.write_all(root.encode().as_bytes())?;
            pin.file.sync_all()?;
            pin.registration.as_ref().expect("registered pin").0.0.sync_all()?;
            return Ok(pin);
        }
        Err(invalid("live root name collisions"))
    }
}

#[derive(Clone, Copy)]
pub struct Limits { pub max_objects: usize, pub max_metadata_bytes: u64 }
impl Default for Limits {
    fn default() -> Self { Self { max_objects: 262_144, max_metadata_bytes: 256 * 1024 * 1024 } }
}
#[derive(Default, Debug)]
pub struct Report {
    pub applied: bool, pub roots: usize, pub live_mounts: usize, pub retained_objects: usize,
    pub candidate_objects: usize, pub candidate_bytes: u64, pub candidate_allocated_bytes: u64,
    pub deleted_objects: usize, pub deleted_bytes: u64, pub deleted_allocated_bytes: u64,
    pub unexpected_entries: usize,
    pub candidate_packs: usize, pub deleted_packs: usize, pub retained_packs: usize,
    pub candidate_pack_bytes: u64, pub deleted_pack_bytes: u64,
    pub candidate_pack_allocated_bytes: u64, pub deleted_pack_allocated_bytes: u64,
    pub uncollected_packed_objects: usize,
    pub candidate_pack_rewrites: usize, pub rewritten_packs: usize,
    pub replacement_pack_bytes: u64, pub replacement_pack_allocated_bytes: u64,
}
fn same(left: &Metadata, right: &Metadata) -> bool {
    (left.dev(), left.ino(), left.len(), left.mode(), left.uid(), left.nlink(), left.ctime(), left.ctime_nsec())
        == (right.dev(), right.ino(), right.len(), right.mode(), right.uid(), right.nlink(), right.ctime(), right.ctime_nsec())
}
fn live_roots(pins: &Directory, roots: &mut BTreeSet<Root>) -> io::Result<(usize, Vec<OsString>)> {
    let mut count = 0;
    let mut stale = Vec::new();
    for (index, entry) in fs::read_dir(pins.path())?.enumerate() {
        if index >= 4096 { return Err(invalid("live root inventory limit")); }
        let entry = entry?;
        let name = entry.file_name();
        let text = name.to_str().ok_or_else(|| invalid("invalid pin name"))?;
        if text.len() != 38 || !text.starts_with("mount-")
            || !text[6..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(invalid("unexpected pin entry"));
        }
        let mut file = match OpenOptions::new().read(true).custom_flags(NOFOLLOW | NONBLOCK).open(entry.path()) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let before = file.metadata()?;
        if !before.is_file() || !owned(&before) || before.nlink() != 1 {
            return Err(invalid("invalid pin file ownership or type"));
        }
        match exclusive(&file) {
            Ok(()) => { stale.push(name); continue; },
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(error) => return Err(error),
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut file).take(97).read_to_end(&mut bytes)?;
        if bytes.len() > 96 || !same(&before, &file.metadata()?) {
            return Err(invalid("live root changed while reading"));
        }
        roots.insert(Root::decode(&bytes)?);
        count += 1;
    }
    Ok((count, stale))
}
fn add_ids(target: &mut HashSet<ObjectId>, ids: impl IntoIterator<Item = ObjectId>, limit: usize) -> io::Result<()> {
    for id in ids {
        target.insert(id);
        if target.len() > limit { return Err(invalid("retained object limit")); }
    }
    Ok(())
}
fn mark(store: &Store, roots: &BTreeSet<Root>, limits: Limits) -> io::Result<HashSet<ObjectId>> {
    if roots.len() > 256 { return Err(invalid("retained root limit")); }
    let manifests: Vec<_> = roots.iter().filter_map(|root| match root {
        Root::Manifest(id) => Some(*id), _ => None,
    }).collect();
    let mut retained = HashSet::new();
    let mut remaining = limits.max_metadata_bytes;
    if !manifests.is_empty() {
        let closure = closure::inspect_with_limits(store, &manifests, false, closure::Limits {
            max_objects: limits.max_objects, max_metadata_bytes: limits.max_metadata_bytes,
            ..closure::Limits::default()
        })?;
        if !closure.complete || !closure.issues.is_empty() || closure.issues_truncated {
            return Err(invalid("incomplete retained manifest closure"));
        }
        charge(store, &closure.metadata, &mut remaining)?;
        add_ids(&mut retained, closure.metadata.into_iter().chain(closure.payloads), limits.max_objects)?;
    }
    // Named history and live pins frequently share almost every recipe. Decode
    // their union once and charge distinct metadata once across typed roots.
    let chunked: Vec<_> = roots.iter().filter_map(|root| match root {
        Root::ChunkedGeneration(id) => Some(*id), _ => None,
    }).collect();
    if !chunked.is_empty() {
        let closure = casfs_core::chunked_generation::retained_generations(store, &chunked,
            limits.max_objects, remaining, ChunkLimits { max_bytes: 64 << 30, max_chunks: 1 << 20 })?;
        remaining = remaining.checked_sub(closure.metadata_bytes)
            .ok_or_else(|| invalid("chunked metadata byte limit"))?;
        add_ids(&mut retained, closure.objects, limits.max_objects)?;
    }
    for root in roots {
        match *root {
            Root::Manifest(_) | Root::ChunkedGeneration(_) | Root::TypedPaged(_) => (),
            Root::Paged(id) => {
                let (meta, payloads) = casfs_core::paged::retained_objects(store, id,
                    limits.max_objects, remaining)?;
                charge(store, &meta, &mut remaining)?;
                add_ids(&mut retained, meta.into_iter().chain(payloads), limits.max_objects)?;
            },
            Root::Chunks(id) => {
                charge(store, &[id], &mut remaining)?;
                let chunks = store.chunk_recipe_children(id, ChunkLimits {
                    max_bytes: 64 * 1024 * 1024 * 1024,
                    // Repeated recipe rows can name the same physical chunk.
                    // Charge distinct objects below, independently of the wire limit.
                    max_chunks: 1 << 20,
                })?;
                add_ids(&mut retained, std::iter::once(id).chain(chunks), limits.max_objects)?;
            },
        }
    }
    let typed: Vec<_> = roots.iter().filter_map(|root| match root {
        Root::TypedPaged(id) => Some(*id), _ => None,
    }).collect();
    if !typed.is_empty() {
        let closure = casfs_core::typed_paged::retained_roots(store, &typed,
            casfs_core::typed_paged::Limits { max_objects:limits.max_objects,
                max_metadata_bytes:remaining, ..Default::default() },
            ChunkLimits { max_bytes:64<<30,max_chunks:1<<20 })?;
        add_ids(&mut retained, closure.objects, limits.max_objects)?;
    }
    Ok(retained)
}
fn charge(store: &Store, ids: &[ObjectId], remaining: &mut u64) -> io::Result<()> {
    for id in ids {
        let bytes = store.local_object_len_unverified(*id)?;
        *remaining = remaining.checked_sub(bytes).ok_or_else(|| invalid("retained metadata byte limit"))?;
    }
    Ok(())
}

/// Authenticate all metadata before the first unlink. Regular data IDs may be
/// absent in a lazy cache; their names remain protected from this sweep.
pub fn collect(path: &Path, explicit: &[Root], apply: bool, limits: Limits) -> io::Result<Report> {
    let maximum = Limits::default();
    if limits.max_objects == 0 || limits.max_objects > maximum.max_objects
        || limits.max_metadata_bytes == 0 || limits.max_metadata_bytes > maximum.max_metadata_bytes {
        return Err(invalid("collection budget outside supported range"));
    }
    let directory = Directory::open(path)?;
    format(&directory)?;
    let objects = Directory::open(&directory.path().join("objects"))?;
    exclusive(&objects.0)?;
    let typed_capability = format(&directory)?;
    let store = Store::open(objects.path())?;
    let mut roots: BTreeSet<_> = explicit.iter().copied().collect();
    let pin_directory = pins(&directory, false)?;
    let (live_mounts, stale) = match &pin_directory {
        Some(pins) => live_roots(pins, &mut roots)?, None => (0, Vec::new()),
    };
    let mut collector_barrier = None;
    let mut runtime_barrier = None;
    let namespaces: [(&str,fn(ObjectId)->Root);3] = [
        ("refs",Root::Manifest),(".chunk-refs",Root::ChunkedGeneration),(".chunk-paged-refs",Root::TypedPaged)];
    for (name, kind) in namespaces {
        let ref_path = directory.path().join(name);
        let ref_directory = match Directory::open(&ref_path) {
            Ok(directory) => Some(directory),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let refs = super::refs::inspect_refs(&ref_directory.as_ref().map_or(ref_path, Directory::path))?;
        if !refs.is_clean() { return Err(invalid("reference recovery required before collection")); }
        for reference in refs.refs {
            if name == "refs" && reference.name == runtime::GUARD {
                let (id, bytes, manifest) = runtime::roots(&directory, &store, &reference)?;
                runtime_barrier = Some((id, bytes));
                roots.insert(Root::Manifest(manifest));
                if roots.len() > 256 { return Err(invalid("retained root limit")); }
                continue;
            }
            if name == ".chunk-refs" && reference.name == crate::store_format::COLLECTOR_BARRIER_REF {
                collector_barrier = Some(crate::store_format::validate_collector_barrier(
                    &store, reference.head, &reference.sealed,
                )?);
                continue;
            }
            roots.extend(reference.sealed.into_iter().map(kind));
            if roots.len() > 256 { return Err(invalid("retained root limit")); }
        }
    }
    if typed_capability && collector_barrier.is_none() {
        return Err(invalid("typed capability is missing its collector barrier"));
    }
    match fs::symlink_metadata(directory.path().join(runtime::EPOCHS)) {
        Ok(_) if runtime_barrier.is_none() => return Err(invalid("missing runtime collector barrier")),
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let barriers = [collector_barrier, runtime_barrier];
    let mut mark_limits = limits;
    for (_, bytes) in barriers.iter().flatten() {
        mark_limits.max_objects = mark_limits.max_objects.checked_sub(1)
            .ok_or_else(|| invalid("collector barrier object budget"))?;
        mark_limits.max_metadata_bytes = mark_limits.max_metadata_bytes.checked_sub(*bytes)
            .ok_or_else(|| invalid("collector barrier metadata budget"))?;
    }
    let mut retained = mark(&store, &roots, mark_limits)?;
    for (id, _) in barriers.into_iter().flatten() {
        retained.insert(id);
    }
    let mut report = Report { applied: apply, roots: roots.len(), live_mounts,
        retained_objects: retained.len(), ..Report::default() };
    let packed = packs::Sweep::prepare(&objects, &retained, limits.max_objects, &mut report)?;
    let mut candidates = Vec::new();
    for (index, entry) in fs::read_dir(objects.path())?.enumerate() {
        if index >= limits.max_objects { return Err(invalid("object inventory limit")); }
        let entry = entry?;
        let name = entry.file_name();
        if name == casfs_core::pack::PACK_DIRECTORY {
            // Pack indexes were authenticated before planning any removals.
            continue;
        }
        let id = name.to_str().and_then(|text| text.parse::<ObjectId>().ok())
            .filter(|id| name == id.to_string().as_str());
        let Some(id) = id else { report.unexpected_entries += 1; continue; };
        let stat = fs::symlink_metadata(entry.path())?;
        if !stat.is_file() || !owned(&stat) || stat.nlink() != 1 {
            return Err(invalid("canonical object is not a private single-link regular file"));
        }
        if retained.contains(&id) { continue; }
        let blocks = stat.blocks().checked_mul(512).ok_or_else(|| invalid("allocation overflow"))?;
        report.candidate_bytes = report.candidate_bytes.checked_add(stat.len())
            .ok_or_else(|| invalid("candidate byte count overflow"))?;
        report.candidate_allocated_bytes = report.candidate_allocated_bytes.checked_add(blocks)
            .ok_or_else(|| invalid("candidate allocation overflow"))?;
        candidates.push((id, stat, blocks));
    }
    candidates.sort_unstable_by_key(|(id, _, _)| *id);
    report.candidate_objects = candidates.len();
    if apply {
        packed.validate()?;
        for (id, before, _) in &candidates {
            if !same(before, &fs::symlink_metadata(objects.path().join(id.to_string()))?) {
                return Err(invalid("candidate changed before collection"));
            }
        }
        for (id, before, blocks) in candidates {
            let path = objects.path().join(id.to_string());
            if !same(&before, &fs::symlink_metadata(&path)?) {
                return Err(invalid("candidate changed during collection"));
            }
            fs::remove_file(path)?;
            report.deleted_objects += 1;
            report.deleted_bytes += before.len();
            report.deleted_allocated_bytes += blocks;
        }
        objects.0.sync_all()?;
        packed.apply(&mut report)?;
        if let Some(pins) = pin_directory {
            for name in stale {
                let path = pins.path().join(name);
                let file = match OpenOptions::new().read(true).custom_flags(NOFOLLOW | NONBLOCK).open(&path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                };
                exclusive(&file)?;
                match fs::remove_file(path) {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => return Err(error),
                }
            }
            pins.0.sync_all()?;
        }
    }
    Ok(report)
}
