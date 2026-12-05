//! Foreground mount boundaries and kernel-observed lifecycle.
use casfs_core::{manifest::Manifest, Store};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStringExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    process::Command,
};
extern "C" {
    fn getuid() -> u32;
    fn flock(fd: i32, operation: i32) -> i32;
}
#[derive(Debug, PartialEq, Eq)]
struct MountInfo {
    id: u64,
    path: PathBuf,
    filesystem: Vec<u8>,
    source: Vec<u8>,
    options: Vec<u8>,
}
fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed kernel mount information",
    )
}
fn unescape(value: &[u8]) -> io::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(value.len());
    let mut position = 0;
    while position < value.len() {
        if value[position] != b'\\' {
            output.push(value[position]);
            position += 1;
            continue;
        }
        let code = value
            .get(position + 1..position + 4)
            .ok_or_else(malformed)?;
        output.push(match code {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => return Err(malformed()),
        });
        position += 4;
    }
    Ok(output)
}
fn parse_mounts(bytes: &[u8]) -> io::Result<Vec<MountInfo>> {
    let mut mounts = Vec::new();
    for line in bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let fields: Vec<_> = line.split(|byte| *byte == b' ').collect();
        let separator = fields
            .iter()
            .position(|field| *field == b"-")
            .ok_or_else(malformed)?;
        if separator < 6 || fields.len() != separator + 4 {
            return Err(malformed());
        }
        let id = std::str::from_utf8(fields[0])
            .map_err(|_| malformed())?
            .parse()
            .map_err(|_| malformed())?;
        mounts.push(MountInfo {
            id,
            path: PathBuf::from(OsString::from_vec(unescape(fields[4])?)),
            filesystem: unescape(fields[separator + 1])?,
            source: unescape(fields[separator + 2])?,
            options: fields[5].to_vec(),
        });
    }
    Ok(mounts)
}
fn read_mounts() -> io::Result<Vec<MountInfo>> {
    let mut data = Vec::new();
    File::open("/proc/self/mountinfo")?
        .take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut data)?;
    if data.len() > 16 * 1024 * 1024 {
        return Err(malformed());
    }
    parse_mounts(&data)
}
fn is_casfs(mount: &MountInfo) -> bool {
    mount.filesystem == b"fuse.casfs-cow" && casfs_fuse::is_mount_source(&mount.source)
}
fn fd_mount_id(file: &File) -> io::Result<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .ok_or_else(malformed)?
        .trim()
        .parse()
        .map_err(|_| malformed())
}
fn visible_mount<'a>(path: &Path, mounts: &'a [MountInfo]) -> io::Result<Option<&'a MountInfo>> {
    // Linux O_PATH pins the mount even with mode-000 roots or dead FUSE.
    // Observe its ID rather than assuming mountinfo order for overmounts.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(0x200000)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let id = fd_mount_id(&file)?;
    Ok(mounts
        .iter()
        .find(|mount| mount.id == id && mount.path == path))
}
// A disconnected FUSE mount can reject the final stat with ENOTCONN.
// Resolving its parent still allows detaching the exact kernel mount.
fn mount_path(path: &Path) -> io::Result<PathBuf> {
    if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(super::invalid("mountpoint must not be a symlink"));
    }
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(107) =>
        {
            let name = path
                .file_name()
                .ok_or_else(|| super::invalid("mountpoint needs a final directory name"))?;
            Ok(super::parent(path).canonicalize()?.join(name))
        }
        Err(error) => Err(error),
    }
}
pub(crate) fn status(path: &Path) -> io::Result<bool> {
    let path = mount_path(path)?;
    let mounts = read_mounts()?;
    let found = visible_mount(&path, &mounts)?;
    let mounted = found.is_some_and(is_casfs);
    let detail = found
        .map(|mount| {
            format!(
                ",\"mount_id\":{},\"filesystem\":{},\"source\":{},\"options\":{}",
                mount.id,
                super::quoted(&String::from_utf8_lossy(&mount.filesystem)),
                super::quoted(&String::from_utf8_lossy(&mount.source)),
                super::quoted(&String::from_utf8_lossy(&mount.options)),
            )
        })
        .unwrap_or_default();
    super::line(&format!(
        "{{\"schema\":\"casfs.mount.status.v1\",\"mounted\":{mounted},\"mountpoint_hex\":{}{detail}}}",
        super::quoted(&super::hex(path.as_os_str())),
    ))?;
    Ok(mounted)
}
pub(crate) fn unmount(path: &Path) -> io::Result<()> {
    let path = mount_path(path)?;
    let mounts = read_mounts()?;
    let mount =
        visible_mount(&path, &mounts)?.ok_or_else(|| super::invalid("no mount at this path"))?;
    if !is_casfs(mount) {
        return Err(super::invalid("this path is not a casfs-cow FUSE mount"));
    }
    let output = Command::new("fusermount3")
        .arg("-u")
        .arg("--")
        .arg(&path)
        .output()?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(4096)]);
        return Err(io::Error::other(format!(
            "fusermount3 exited {}: {}",
            output.status,
            detail.trim()
        )));
    }
    if read_mounts()?.iter().any(|entry| entry.id == mount.id) {
        return Err(io::Error::other(
            "kernel still reports the mount after fusermount3 succeeded",
        ));
    }
    Ok(())
}

pub(crate) fn mounted_id(path: &Path) -> io::Result<Option<u64>> {
    let path = mount_path(path)?;
    let mounts = read_mounts()?;
    Ok(visible_mount(&path, &mounts)?
        .filter(|mount| is_casfs(mount))
        .map(|mount| mount.id))
}

pub(crate) fn unmount_if_present(path: &Path) -> io::Result<bool> {
    let path = mount_path(path)?;
    let mounts = read_mounts()?;
    match visible_mount(&path, &mounts)? {
        None => Ok(false),
        Some(mount) if is_casfs(mount) => {
            unmount(&path)?;
            Ok(true)
        }
        Some(_) => Err(super::invalid("refusing to detach an unrelated filesystem")),
    }
}

struct Directory {
    file: File,
    path: PathBuf,
}
impl Directory {
    fn open(path: &Path, private: bool) -> io::Result<Self> {
        Self::acquire(path, private, true)
    }
    fn acquire(path: &Path, private: bool, empty: bool) -> io::Result<Self> {
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err(super::invalid(
                "mountpoint and upper must be real directories",
            ));
        }
        let path = path.canonicalize()?;
        let file = File::open(&path)?;
        let metadata = file.metadata()?;
        // SAFETY: getuid has no memory preconditions.
        let uid = unsafe { getuid() };
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
            return Err(super::invalid(
                "mountpoint and upper must be owned by the caller and not writable by others",
            ));
        }
        if private && metadata.mode() & 0o777 != 0o700 {
            return Err(super::invalid("upper directory must have mode 0700"));
        }
        // SAFETY: this is an open directory fd. LOCK_EX | LOCK_NB holds the
        // lease until close, preventing cooperating managers sharing an upper.
        if unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let directory = Self { file, path };
        if empty
            && fs::read_dir(directory.pinned_path())?
                .next()
                .transpose()?
                .is_some()
        {
            return Err(super::invalid("mountpoint and upper must be empty"));
        }
        Ok(directory)
    }
    fn pinned_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }
    fn mount_id(&self) -> io::Result<u64> {
        fd_mount_id(&self.file)
    }
}
fn disjoint(first: &Path, second: &Path) -> bool {
    !first.starts_with(second) && !second.starts_with(first)
}

const SESSION: &str = ".casfs-session";
struct Session {
    bytes: Vec<u8>,
    identity: (u64, u64),
    mount_id: u64,
    source: Vec<u8>,
    generation: String,
}
impl Session {
    fn create(
        upper: &Directory,
        point: &Path,
        mount_id: u64,
        source: &str,
        generation: casfs_core::ObjectId,
    ) -> io::Result<Self> {
        let namespace = fs::metadata("/proc/self/ns/mnt")?;
        let metadata = upper.file.metadata()?;
        let text = format!(
            "CASFS_SESSION_1\n{mount_id}\n{}\n{}\n{}\n{}\n{}\n{source}\n{generation}\n",
            namespace.dev(),
            namespace.ino(),
            metadata.dev(),
            metadata.ino(),
            super::hex(point.as_os_str())
        );
        if text.len() > 4096 {
            return Err(super::invalid("session path record exceeds 4096 bytes"));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(upper.pinned_path().join(SESSION))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        upper.file.sync_all()?;
        Self::load(upper, point)
    }
    fn load(upper: &Directory, point: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(0x20800)
            .open(upper.pinned_path().join(SESSION))?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { getuid() }
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(super::invalid(
                "invalid session record ownership, type or mode",
            ));
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut file).take(4097).read_to_end(&mut bytes)?;
        if bytes.len() > 4096 || !bytes.ends_with(b"\n") {
            return Err(super::invalid("invalid session record length"));
        }
        let text =
            std::str::from_utf8(&bytes).map_err(|_| super::invalid("invalid session record"))?;
        let fields: Vec<_> = text.lines().collect();
        if fields.len() != 9 || fields[0] != "CASFS_SESSION_1" {
            return Err(super::invalid("invalid session record format"));
        }
        let number = |index: usize| {
            fields[index]
                .parse::<u64>()
                .map_err(|_| super::invalid("invalid session identity"))
        };
        let namespace = fs::metadata("/proc/self/ns/mnt")?;
        let upper_meta = upper.file.metadata()?;
        if (number(2)?, number(3)?) != (namespace.dev(), namespace.ino())
            || (number(4)?, number(5)?) != (upper_meta.dev(), upper_meta.ino())
            || fields[6] != super::hex(point.as_os_str())
        {
            return Err(super::invalid(
                "session namespace, upper or mountpoint differs",
            ));
        }
        let source = fields[7].as_bytes().to_vec();
        if source.len() != 42 || !casfs_fuse::is_mount_source(&source) {
            return Err(super::invalid(
                "session requires a unique mount source token",
            ));
        }
        let generation = fields[8].parse::<casfs_core::ObjectId>()?.to_string();
        let mount_id = number(1)?;
        Ok(Self {
            bytes,
            identity: (metadata.dev(), metadata.ino()),
            mount_id,
            source,
            generation,
        })
    }
    fn remove_if_empty(&self, upper: &Directory) -> io::Result<()> {
        for entry in fs::read_dir(upper.pinned_path())? {
            if entry?.file_name() != SESSION {
                return Err(super::invalid(
                    "session cleanup found unremoved upper entries",
                ));
            }
        }
        let path = upper.pinned_path().join(SESSION);
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(0x20800)
            .open(&path)?;
        let meta = file.metadata()?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut file).take(4097).read_to_end(&mut bytes)?;
        if (meta.dev(), meta.ino()) != self.identity || bytes != self.bytes {
            return Err(super::invalid("session record changed during cleanup"));
        }
        fs::remove_file(path)?;
        upper.file.sync_all()
    }
}

/// Discard only a proven dead session's ephemeral upper. The source token
/// prevents a recycled mount ID from authorizing an unrelated detach.
pub(crate) fn reap(point: &Path, upper_path: &Path) -> io::Result<bool> {
    let point = mount_path(point)?;
    let upper = Directory::acquire(upper_path, true, false)?;
    if !disjoint(&point, &upper.path) {
        return Err(super::invalid("mountpoint and upper must be disjoint"));
    }
    let mounts = read_mounts()?;
    let upper_mount_id = upper.mount_id()?;
    if !mounts
        .iter()
        .any(|m| m.id == upper_mount_id && m.filesystem == b"tmpfs")
    {
        return Err(super::invalid("recovery upper must be on tmpfs"));
    }
    let session = match Session::load(&upper, &point) {
        Ok(record) => record,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if fs::read_dir(upper.pinned_path())?
                .next()
                .transpose()?
                .is_some()
                || mounts.iter().any(|m| m.path == point)
            {
                return Err(super::invalid(
                    "missing session record; refusing to adopt state",
                ));
            }
            super::line("{\"schema\":\"casfs.reap.v1\",\"changed\":false}")?;
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    // Inspect the entire upper before detaching anything. The exclusive upper
    // lease remains held through deletion and final session-record removal.
    casfs_cli::lifecycle::preflight_ephemeral(&upper.file)?;
    if mounts
        .iter()
        .any(|m| m.path != point && m.path.starts_with(&point))
    {
        return Err(super::invalid(
            "a nested filesystem occupies the session mount",
        ));
    }
    let visible = visible_mount(&point, &mounts)?;
    if let Some(mount) = mounts.iter().find(|m| m.id == session.mount_id) {
        if mount.path != point
            || mount.source != session.source
            || !is_casfs(mount)
            || visible.map(|m| m.id) != Some(session.mount_id)
        {
            return Err(super::invalid(
                "original session mount is covered, moved or replaced",
            ));
        }
        let output = Command::new("fusermount3")
            .args(["-u", "-z", "--"])
            .arg(&point)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "dead session detach failed: {}",
                output.status
            )));
        }
        if read_mounts()?
            .iter()
            .any(|m| m.id == session.mount_id && m.source == session.source)
        {
            return Err(io::Error::other(
                "original dead session mount remains attached",
            ));
        }
    } else if visible.is_some() || mounts.iter().any(|m| m.path == point) {
        return Err(super::invalid("another filesystem occupies the mountpoint"));
    }
    casfs_cli::lifecycle::cleanup_ephemeral(&upper.file)?;
    session.remove_if_empty(&upper)?;
    super::line(&format!("{{\"schema\":\"casfs.reap.v1\",\"changed\":true,\"mount_id\":{},\"initial_generation\":\"{}\"}}",
        session.mount_id, session.generation))?;
    Ok(true)
}

fn writable_paths(store_path: &Path, mountpoint: &Path, upper: &Path)
    -> io::Result<(PathBuf, Directory, Directory)>
{
    let store_path = store_path.canonicalize()?;
    let requested_point = mount_path(mountpoint)?;
    if read_mounts()?
        .iter()
        .any(|mount| mount.path == requested_point)
    {
        return Err(super::invalid("mountpoint is already a filesystem mount"));
    }
    let point = Directory::open(mountpoint, false)?;
    let upper = Directory::open(upper, true)?;
    if !disjoint(&store_path, &point.path)
        || !disjoint(&store_path, &upper.path)
        || !disjoint(&point.path, &upper.path)
    {
        return Err(super::invalid(
            "store, mountpoint and upper must be disjoint directories",
        ));
    }
    let mounts = read_mounts()?;
    if mounts.iter().any(|mount| mount.path == point.path) {
        return Err(super::invalid("mountpoint is already a filesystem mount"));
    }
    let upper_id = upper.mount_id()?;
    if !mounts
        .iter()
        .any(|mount| mount.id == upper_id && mount.filesystem == b"tmpfs")
    {
        return Err(super::invalid("upper must be on a real tmpfs filesystem"));
    }
    Ok((store_path, point, upper))
}

pub(crate) fn mount(
    store_path: &Path,
    store: Store,
    manifest: &Manifest,
    generation: casfs_core::ObjectId,
    mountpoint: &Path,
    upper: &Path,
    started: std::time::Instant,
    metadata: &super::metadata::Receipt,
    quota: casfs_fuse::MountQuotaLimits,
) -> io::Result<()> {
    let preflight_started = std::time::Instant::now();
    let (store_path, point, upper) = writable_paths(store_path, mountpoint, upper)?;
    let mount_preflight_ns = preflight_started.elapsed().as_nanos();
    let overlay_started = std::time::Instant::now();
    let overlay = std::sync::Arc::new(std::sync::Mutex::new(casfs_cli::overlay::Overlay::new(
        store.clone(),
        manifest,
        &upper.pinned_path(),
    )?));
    let overlay_construct_ns = overlay_started.elapsed().as_nanos();
    run_writable(store_path, store, generation, point, upper, started, overlay,
        Startup::Ephemeral { metadata, mount_preflight_ns, overlay_construct_ns }, quota)
}

enum Startup<'a> {
    Ephemeral { metadata: &'a super::metadata::Receipt, mount_preflight_ns: u128, overlay_construct_ns: u128 },
    Chunked { entries: usize, root_metadata_bytes: u64, mount_preflight_ns: u128, overlay_construct_ns: u128 },
    Journal,
}

pub(crate) fn mount_chunked(store_path: &Path, store: Store,
    tree: &casfs_core::chunked_generation::ChunkedGeneration, generation: casfs_core::ObjectId,
    mountpoint: &Path, upper: &Path, started: std::time::Instant,
    quota: casfs_fuse::MountQuotaLimits,
    read_ahead: Option<casfs_core::pack::fastcdc::ReadAheadBudgetLimits>,
) -> io::Result<()> {
    let preflight = std::time::Instant::now();
    let (store_path, point, upper) = writable_paths(store_path, mountpoint, upper)?;
    let mount_preflight_ns = preflight.elapsed().as_nanos();
    let root_metadata_bytes = store.local_object_len_unverified(generation)?;
    let constructing = std::time::Instant::now();
    let mut overlay = casfs_cli::overlay::Overlay::from_chunked_generation(store.clone(), tree,
        &upper.pinned_path(), casfs_core::pack::fastcdc::ChunkLimits::default())?;
    if let Some(limits) = read_ahead { overlay.enable_read_ahead(limits)?; }
    let overlay = std::sync::Arc::new(std::sync::Mutex::new(overlay));
    let overlay_construct_ns = constructing.elapsed().as_nanos();
    run_writable(store_path, store, generation, point, upper, started, overlay,
        Startup::Chunked { entries:tree.entries().len(), root_metadata_bytes, mount_preflight_ns, overlay_construct_ns }, quota)
}

/// Keep directory ownership throughout private replay. This path creates no
/// mount or control session, and the core scanner never repairs the WAL.
pub(crate) fn export_journal(
    store_path: &Path, store: Store, upper_path: &Path, journal_path: &Path,
    identity: casfs_core::wal::WalIdentity, limits: casfs_core::wal::WalLimits,
    max_logical_bytes: u64,
) -> io::Result<(Manifest, casfs_core::wal::WalSummary)> {
    stopped_journal(store_path, upper_path, journal_path, |upper, journal| {
        casfs_cli::overlay::Overlay::export_journal(
            store, upper, journal, identity, limits, max_logical_bytes,
        )
    })
}

pub(crate) fn check_journal(
    store_path: &Path, store: Store, upper_path: &Path, journal_path: &Path,
    identity: casfs_core::wal::WalIdentity, limits: casfs_core::wal::WalLimits,
) -> io::Result<(casfs_cli::overlay::JournalViewCounts, casfs_core::wal::WalSummary)> {
    stopped_journal(store_path, upper_path, journal_path, |upper, journal| {
        casfs_cli::overlay::Overlay::check_journal(store, upper, journal, identity, limits)
    })
}

/// Share ownership checks and cleanup for offline inspection and export. The
/// caller keeps the journal pathname stable: core acquires its own directory
/// pin from that name, independently of this manager's directory handle.
/// The operation owns only its disposable upper data.
fn stopped_journal<T>(
    store_path: &Path, upper_path: &Path, journal_path: &Path,
    replay: impl FnOnce(&Path, &Path) -> io::Result<T>,
) -> io::Result<T> {
    let store_path = store_path.canonicalize()?;
    let upper = Directory::open(upper_path, true)?;
    let journal = Directory::acquire(journal_path, true, false)?;
    if !disjoint(&store_path, &upper.path)
        || !disjoint(&store_path, &journal.path)
        || !disjoint(&upper.path, &journal.path)
    {
        return Err(super::invalid("journal, store and upper must be disjoint directories"));
    }
    let upper_id = upper.mount_id()?;
    if !read_mounts()?.iter()
        .any(|mount| mount.id == upper_id && mount.filesystem == b"tmpfs")
    {
        return Err(super::invalid("upper must be on a real tmpfs filesystem"));
    }
    let result = replay(&upper.pinned_path(), &journal.path)?;
    // Overlay owns and drops only its own staging data. Do not report a clean
    // offline result if its temporary upper was not completely released.
    if fs::read_dir(upper.pinned_path())?.next().transpose()?.is_some() {
        return Err(io::Error::other("journal replay left private staging data"));
    }
    Ok(result)
}

pub(crate) fn mount_journaled(
    store_path: &Path, store: Store, mountpoint: &Path, upper: &Path, journal_path: &Path,
    identity: casfs_core::wal::WalIdentity, limits: casfs_core::wal::WalLimits,
    resume: bool, started: std::time::Instant,
) -> io::Result<()> {
    let (store_path, point, upper) = writable_paths(store_path, mountpoint, upper)?;
    let journal = Directory::acquire(journal_path, true, false)?;
    if [&store_path, &point.path, &upper.path].iter()
        .any(|other| !disjoint(other, &journal.path))
    {
        return Err(super::invalid("journal, store, upper and mountpoint must be disjoint"));
    }
    let overlay = std::sync::Arc::new(std::sync::Mutex::new(
        casfs_cli::overlay::Overlay::new_journaled(store.clone(), &upper.pinned_path(),
            &journal.path, identity, limits, resume)?,
    ));
    let result = run_writable(store_path, store, identity.base, point, upper,
        started, overlay, Startup::Journal, casfs_fuse::MountQuotaLimits::default());
    drop(journal);
    result
}

fn run_writable(
    store_path: PathBuf, store: Store, generation: casfs_core::ObjectId,
    point: Directory, upper: Directory, started: std::time::Instant,
    overlay: std::sync::Arc<std::sync::Mutex<casfs_cli::overlay::Overlay>>,
    startup: Startup<'_>,
    quota: casfs_fuse::MountQuotaLimits,
) -> io::Result<()> {
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let source = format!("casfs-cow:{token}");
    let mut session = None;
    let mut control = None;
    let fuse_started = std::time::Instant::now();
    let result = {
        let mut ready = || -> io::Result<()> {
            let identity = pin_new_session(&point.path)?;
            let mount_id = fd_mount_id(&identity)?;
            if !read_mounts()?.iter().any(|mount|
                mount.id == mount_id && mount.path == point.path
                    && mount.source == source.as_bytes()
                    && mount.options.split(|byte| *byte == b',').any(|option| option == b"rw"))
            {
                return Err(super::invalid("writable mount identity or kernel options differ"));
            }
            session = Some(Session::create(
                &upper,
                &point.path,
                mount_id,
                &source,
                generation,
            )?);
            control = Some(super::control::Server::start(
                std::sync::Arc::clone(&overlay),
                store.clone(),
                store_path.clone(),
                point.path.clone(),
                &upper.pinned_path(),
                generation,
                identity,
                matches!(&startup, Startup::Chunked { .. }),
            )?);
            // Readiness telemetry is optional evidence. A closed pipe or full
            // log file must not abort a mounted filesystem with a live session.
            let fuse_control_ready_ns = fuse_started.elapsed().as_nanos();
            match &startup {
                Startup::Ephemeral { metadata, mount_preflight_ns, overlay_construct_ns } => {
                    let _ = super::line(&metadata.startup(generation, started.elapsed().as_nanos(),
                        *mount_preflight_ns, *overlay_construct_ns, fuse_control_ready_ns));
                }
                Startup::Chunked { entries, root_metadata_bytes, mount_preflight_ns, overlay_construct_ns } => {
                    let elapsed_ns = started.elapsed().as_nanos();
                    let hydration = super::hydration::stats_json(&store);
                    let _ = super::line(&format!("{{\"schema\":\"casfs.chunked.mount.v1\",\"phase\":\"ready\",\"generation\":\"{generation}\",\"mount_id\":{mount_id},\"entries\":{entries},\"root_metadata_bytes\":{root_metadata_bytes},\"elapsed_ns\":{elapsed_ns},\"mount_preflight_ns\":{mount_preflight_ns},\"overlay_construct_ns\":{overlay_construct_ns},\"fuse_control_ready_ns\":{fuse_control_ready_ns},\"hydration\":{hydration}}}"));
                }
                Startup::Journal => {
                    let (summary, repaired, fenced) = overlay.lock()
                        .map_err(|_| io::Error::from_raw_os_error(5))?.journal_status()
                        .ok_or_else(|| super::invalid("journal status unavailable at ready"))?;
                    let _ = super::line(&super::journal::event("ready", summary, repaired,
                        fenced, mount_id, &source, started.elapsed().as_nanos()));
                }
            }
            if store.origin_enabled() {
                let _ = super::line(&super::hydration::event(
                    &store,
                    generation,
                    "ready",
                    started.elapsed().as_nanos(),
                ));
            }
            Ok(())
        };
        casfs_fuse::mount_with_ready_named_quota(
            std::sync::Arc::clone(&overlay),
            &point.path,
            &source,
            quota,
            &mut ready,
        )
    };
    drop(control);
    let final_journal = if matches!(startup, Startup::Journal) {
        overlay.lock().map_err(|_| io::Error::from_raw_os_error(5))?.journal_status()
    } else { None };
    drop(overlay);
    result?;
    if read_mounts()?
        .iter()
        .any(|mount| mount.path == point.path && is_casfs(mount))
    {
        return Err(io::Error::other(
            "mount loop returned while the kernel mount is still present",
        ));
    }
    let ended_mount_id = session.as_ref().map(|s| s.mount_id);
    if let Some(session) = session {
        session.remove_if_empty(&upper)?;
    }
    if let Some((summary, repaired, fenced)) = final_journal {
        let mount_id = ended_mount_id.ok_or_else(|| super::invalid("journal mount had no ready identity"))?;
        let _ = super::line(&super::journal::event("stopped", summary, repaired, fenced,
            mount_id, &source, started.elapsed().as_nanos()));
        if fenced {
            return Err(io::Error::other("journal requires recovery after an uncertain operation"));
        }
    }
    Ok(())
}

/// A local paged generation has no mutable upper or commit listener. Hold the
/// same mountpoint lease as writable sessions, and pin the actual read-only
/// kernel identity before reporting readiness.
pub(crate) fn mount_paged(
    store_path: &Path,
    tree: casfs_core::paged::PagedTree<'_>,
    generation: casfs_core::ObjectId,
    mountpoint: &Path,
    limits: casfs_core::paged::PageReadLimits,
    started: std::time::Instant,
    metadata_open_ns: u128,
) -> io::Result<()> {
    let opened=tree.open_receipt();let entries=tree.root().direct_entries();
    mount_immutable_paged(store_path,generation,mountpoint,limits,started,metadata_open_ns,
        opened,entries,"casfs.paged.mount.v1","",|point,source,ready|
            casfs_fuse::mount_paged_with_ready_named(tree,point,source,ready))
}

pub(crate) fn mount_typed_paged(
    store_path:&Path,tree:casfs_core::typed_paged::TypedPagedTree<'_>,generation:casfs_core::ObjectId,
    point:&Path,pages:casfs_core::paged::PageReadLimits,limits:casfs_fuse::TypedMountLimits,
    started:std::time::Instant,metadata_open_ns:u128,
)->io::Result<()> {
    let opened=tree.open_receipt();let entries=tree.root().directory.entries();
    let extra=format!(concat!(",\"mount_limits\":{{\"identity_records\":{},\"live_nodes\":{},\"open_handles\":{},",
        "\"active_recipe_chunks\":{},\"per_recipe_bytes\":{},\"per_recipe_chunks\":{},\"attribute_bytes\":{}}}"),
        limits.identity_records,limits.live_nodes,limits.open_handles,limits.active_recipe_chunks,
        limits.per_recipe.max_bytes,limits.per_recipe.max_chunks,limits.attribute_bytes);
    mount_immutable_paged(store_path,generation,point,pages,started,metadata_open_ns,opened,entries,
        "casfs.chunk_paged.mount.v1",&extra,|point,source,ready|
            casfs_fuse::mount_typed_paged_with_ready_named(tree,point,source,limits,ready))
}

fn mount_immutable_paged(
    store_path:&Path,generation:casfs_core::ObjectId,mountpoint:&Path,limits:casfs_core::paged::PageReadLimits,
    started:std::time::Instant,metadata_open_ns:u128,opened:casfs_core::paged::PageReceipt,direct_entries:u64,
    schema:&str,extra:&str,
    run:impl FnOnce(&Path,&str,&mut dyn FnMut()->io::Result<()>)->io::Result<()>,
)->io::Result<()> {
    let preflight_started = std::time::Instant::now();
    let store_path = store_path.canonicalize()?;
    let requested_point = mount_path(mountpoint)?;
    if read_mounts()?.iter().any(|mount| mount.path == requested_point) {
        return Err(super::invalid("mountpoint is already a filesystem mount"));
    }
    let point = Directory::open(mountpoint, false)?;
    if !disjoint(&store_path, &point.path) {
        return Err(super::invalid("store and mountpoint must be disjoint directories"));
    }
    if read_mounts()?.iter().any(|mount| mount.path == point.path) {
        return Err(super::invalid("mountpoint is already a filesystem mount"));
    }
    let mount_preflight_ns = preflight_started.elapsed().as_nanos();
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let source = format!("casfs-cow:{token}");
    let pid = std::process::id();
    let fuse_started = std::time::Instant::now();
    let mut observed_mount_id = None;
    let mut ready_fuse_ns = 0;
    let result = {
        let mut ready = || -> io::Result<()> {
            let identity = pin_new_session(&point.path)?;
            let mount_id = fd_mount_id(&identity)?;
            let mounts = read_mounts()?;
            let observed = mounts.iter().find(|mount| mount.id == mount_id)
                .ok_or_else(|| super::invalid("new paged mount disappeared before ready"))?;
            if observed.path != point.path || observed.source != source.as_bytes()
                || !observed.options.split(|byte| *byte == b',').any(|option| option == b"ro")
            {
                return Err(super::invalid("paged mount identity or read-only option differs"));
            }
            ready_fuse_ns = fuse_started.elapsed().as_nanos();
            observed_mount_id = Some(mount_id);
            // Retain the observed identity, not an fd on the mounted root:
            // that fd would keep ordinary fusermount3 unmount busy.
            drop(identity);
            // Logging remains optional evidence. Do not tear down a working
            // read-only session if its log sink cannot accept another record.
            let _ = super::line(&format!(
                "{{\"schema\":\"{schema}\",\"event\":\"ready\",\"generation\":\"{generation}\",\"pid\":{pid},\"mount_id\":{mount_id},\"source\":{},\"mountpoint_hex\":{},\"read_only\":true,\"local_only\":true,\"direct_entries\":{direct_entries},\"open_receipt\":{{\"objects\":{},\"encoded_bytes\":{}}},\"limits\":{{\"max_objects\":{},\"max_bytes\":{},\"scope\":\"each-operation\"}},\"complete_tree_verified\":false,\"payloads_checked\":false,\"metadata_open_ns\":{metadata_open_ns},\"mount_preflight_ns\":{mount_preflight_ns},\"fuse_ready_ns\":{ready_fuse_ns},\"elapsed_ns\":{}{extra}}}",
                super::quoted(&source), super::quoted(&super::hex(point.path.as_os_str())),
                opened.objects, opened.encoded_bytes, limits.max_objects, limits.max_bytes,
                started.elapsed().as_nanos(),
            ));
            Ok(())
        };
        run(&point.path,&source,&mut ready)
    };
    result?;
    let mount_id = observed_mount_id
        .ok_or_else(|| super::invalid("paged mount returned without a ready identity"))?;
    if read_mounts()?.iter().any(|mount| mount.id == mount_id) {
        return Err(io::Error::other("paged mount loop returned while its kernel mount remains"));
    }
    let _ = super::line(&format!(
        "{{\"schema\":\"{schema}\",\"event\":\"stopped\",\"generation\":\"{generation}\",\"pid\":{pid},\"mount_id\":{mount_id},\"source\":{},\"read_only\":true,\"elapsed_ns\":{}}}",
        super::quoted(&source), started.elapsed().as_nanos(),
    ));
    Ok(())
}

pub(crate) fn commit_mount(path: &Path) -> io::Result<(File, u64)> {
    let path = mount_path(path)?;
    let mounts = read_mounts()?;
    let found = visible_mount(&path, &mounts)?
        .filter(|entry| is_casfs(entry))
        .ok_or_else(|| super::invalid("commit requires a live CASFS mount"))?;
    if found.options.split(|byte| *byte == b',').any(|option| option == b"ro") {
        return Err(io::Error::from_raw_os_error(30));
    }
    let file = File::open(&path)?;
    if fd_mount_id(&file)? != found.id {
        return Err(super::invalid("mount changed while opening commit target"));
    }
    Ok((file, found.id))
}

pub(crate) fn descriptor_mount_id(file: &File) -> io::Result<u64> {
    fd_mount_id(file)
}
fn pin_new_session(path: &Path) -> io::Result<File> {
    // No getattr or readable open before FUSE dispatch begins. This path was
    // canonicalized before mounting; O_PATH and procfs do not call the daemon.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(0x200000)
        .open(path)?;
    let id = fd_mount_id(&file)?;
    if !read_mounts()?
        .iter()
        .any(|mount| mount.id == id && mount.path == path && is_casfs(mount))
    {
        return Err(super::invalid(
            "new FUSE session has no matching kernel mount identity",
        ));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_mount_fields_preserve_raw_names_and_optional_fields() {
        let mounts = parse_mounts(b"41 20 0:7 / /tmp/up\\040per rw,nosuid shared:2 master:1 - tmpfs tmpfs rw,size=65536k\n42 20 0:8 / /tmp/m\\134\\011\\012\xff rw - fuse.casfs-cow casfs-cow rw,user_id=1000\n").unwrap();
        assert_eq!(mounts[0].path, Path::new("/tmp/up per"));
        assert_eq!(
            mounts[1].path,
            PathBuf::from(OsString::from_vec(b"/tmp/m\\\t\n\xff".to_vec()))
        );
        assert!(is_casfs(&mounts[1]));
        assert!(!is_casfs(&mounts[0]));
        assert!(parse_mounts(b"1 2 0:1 / /bad\\099 rw - tmpfs tmpfs rw\n").is_err());
        assert!(parse_mounts(b"1 2 0:1 / /bad rw tmpfs tmpfs rw\n").is_err());
    }
    #[test]
    fn path_components_define_overlap() {
        assert!(!disjoint(Path::new("/store"), Path::new("/store/objects")));
        assert!(!disjoint(Path::new("/same"), Path::new("/same")));
        assert!(disjoint(Path::new("/store"), Path::new("/store-other")));
    }
}
