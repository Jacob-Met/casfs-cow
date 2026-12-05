//! Private two-phase commit channel. Freeze new mutations before flushing the
//! kernel, then capture and publish while all filesystem callbacks are fenced.
use casfs_cli::{
    overlay::Overlay,
    refs::{self, Publish},
};
use casfs_core::{ObjectId, Store};
use std::{
    error::Error,
    fmt,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
const SOCKET: &str = ".casfs-control.sock";
extern "C" {
    fn getuid() -> u32;
    fn syncfs(fd: i32) -> i32;
}
#[derive(Debug)]
pub(crate) struct RemoteError(pub String);
impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl Error for RemoteError {}
fn lock(shared: &Arc<Mutex<Overlay>>) -> io::Result<MutexGuard<'_, Overlay>> {
    shared
        .lock()
        .map_err(|_| io::Error::other("mount state lock poisoned"))
}
fn read_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    Read::by_ref(reader).take(4097).read_line(&mut line)?;
    if line.len() > 4096 || !line.ends_with('\n') {
        return Err(super::invalid("invalid control record length"));
    }
    line.pop();
    Ok(line)
}
fn packet(stream: &mut UnixStream, code: u8, json: &str) -> io::Result<()> {
    writeln!(stream, "{code} {json}")?;
    stream.flush()
}
struct Frozen(Arc<Mutex<Overlay>>);
impl Drop for Frozen {
    fn drop(&mut self) {
        if let Ok(mut overlay) = self.0.lock() {
            overlay.thaw();
        }
    }
}

pub(crate) struct Server {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    path: PathBuf,
    identity: (u64, u64),
}
impl Server {
    pub(crate) fn start(
        shared: Arc<Mutex<Overlay>>,
        store: Store,
        store_path: PathBuf,
        point: PathBuf,
        upper: &Path,
        mut base: ObjectId,
        mount_identity: File,
        chunked: bool,
    ) -> io::Result<Self> {
        let original_mount_id = super::mounts::descriptor_mount_id(&mount_identity)?;
        // An O_PATH descriptor held for the entire session would prevent a
        // normal unmount. Retain the ID captured at mount creation instead.
        drop(mount_identity);
        let path = upper.join(SOCKET);
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let metadata = fs::symlink_metadata(&path)?;
        let identity = (metadata.dev(), metadata.ino());
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("casfs-control".into())
            .spawn(move || {
                while !signal.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                            let mut socket = BufReader::new(stream);
                            if let Err(error) = serve(
                                &mut socket,
                                &shared,
                                &store,
                                &store_path,
                                &point,
                                original_mount_id,
                                &mut base,
                                chunked,
                            ) {
                                let _ = packet(socket.get_mut(), 2, &super::error_record(&error));
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                        Err(error) => {
                            let _ = writeln!(io::stderr(), "{}", super::error_record(&error));
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
            path,
            identity,
        })
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| (m.dev(), m.ino()) == self.identity && m.file_type().is_socket())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn conflict(
    chunked: bool,
    name: &str,
    expected: Option<ObjectId>,
    actual: Option<ObjectId>,
    parent: ObjectId,
    prepared: Option<ObjectId>,
) -> String {
    let schema = if chunked { "casfs.chunked.commit.v1" } else { "casfs.commit.v1" };
    format!("{{\"schema\":\"{schema}\",\"name\":{},\"committed\":false,\"unchanged\":false,\"expected\":{},\"root\":{},\"parent\":\"{parent}\",\"prepared\":{}}}",
        super::quoted(name), super::references::id_json(expected),
        super::references::id_json(actual), super::references::id_json(prepared))
}
fn current(path: &Path, name: &str, chunked: bool) -> io::Result<Option<ObjectId>> {
    if chunked { super::chunked::current(path, name) } else { super::references::current(path, name) }
}
fn serve(
    socket: &mut BufReader<UnixStream>,
    shared: &Arc<Mutex<Overlay>>,
    store: &Store,
    store_path: &Path,
    point: &Path,
    original_mount_id: u64,
    base: &mut ObjectId,
    chunked: bool,
) -> io::Result<()> {
    let request = read_line(socket)?;
    let fields: Vec<_> = request.split(' ').collect();
    if fields.len() == 2 && fields[0] == "STATUS" {
        let requested = fields[1]
            .parse::<u64>()
            .map_err(|_| super::invalid("invalid status mount ID"))?;
        if requested != original_mount_id
            || super::mounts::mounted_id(point)? != Some(original_mount_id)
        {
            return Err(super::invalid(
                "control socket belongs to a different mounted view",
            ));
        }
        let (counts, read_ahead) = {
            let overlay = lock(shared)?;
            (overlay.open_counts(), overlay.read_ahead_status())
        };
        let extra = read_ahead.map(|status| format!(",\"read_ahead\":{}", read_ahead_json(status)))
            .unwrap_or_default();
        let generation_format = if chunked { "CASFSCG1" } else { "manifest" };
        return packet(socket.get_mut(), 0, &format!(
            "{{\"schema\":\"casfs.mount.status.v2\",\"mounted\":true,\"responsive\":true,\"mount_id\":{original_mount_id},\"generation\":\"{base}\",\"generation_format\":\"{generation_format}\",\"daemon_pid\":{},\"open_handles\":{{\"read_only\":{},\"writable\":{},\"directories\":{}}},\"hydration\":{}{extra}}}",
            std::process::id(), counts.read_only, counts.writable, counts.directories,
            super::hydration::stats_json(store)));
    }
    if fields.len() != 3 || !matches!(fields[0], "COMMIT" | "COMMIT-CHUNKED") {
        return Err(super::invalid(
            "expected COMMIT NAME EXPECTED or STATUS MOUNT_ID",
        ));
    }
    if (fields[0] == "COMMIT-CHUNKED") != chunked {
        return Err(super::invalid("commit command does not match mounted generation format"));
    }
    let schema = if chunked { "casfs.chunked.commit.v1" } else { "casfs.commit.v1" };
    // Journaled edits have no checkpoint/publication protocol yet. Reject
    // before looking up an expected ref: that lookup may repair its mirror.
    if lock(shared)?.journal_status().is_some() {
        return Err(io::Error::from_raw_os_error(95));
    }
    let name = fields[1];
    refs::validate_name(name)?;
    let expected = if fields[2] == "-" {
        None
    } else {
        Some(fields[2].parse::<ObjectId>()?)
    };
    let parent = *base;
    let _mutation = store.mutation_lease()?;
    if expected.is_some() && expected != Some(parent) {
        let current = current(store_path, name, chunked)?;
        return packet(
            socket.get_mut(),
            1,
            &conflict(chunked, name, expected, current, parent, None),
        );
    }
    lock(shared)?.freeze()?;
    let _frozen = Frozen(Arc::clone(shared));
    let (_mount_file, mount_id) = super::mounts::commit_mount(point)?;
    if mount_id != original_mount_id {
        return Err(super::invalid(
            "original mount identity changed; refusing commit through a replaced path",
        ));
    }
    writeln!(socket.get_mut(), "READY {mount_id}")?;
    socket.get_mut().flush()?;
    if read_line(socket)? != "COMMIT" {
        return Err(super::invalid("commit confirmation missing"));
    }
    let next = if chunked {
        lock(shared)?.snapshot_chunked()?.store(store)?
    } else {
        lock(shared)?.snapshot()?.store_delta(store, parent)?
    };
    if next == parent && expected == Some(parent) {
        let current = current(store_path, name, chunked)?;
        if current == Some(parent) {
            return packet(socket.get_mut(), 0, &format!("{{\"schema\":\"{schema}\",\"name\":{},\"committed\":false,\"unchanged\":true,\"parent\":\"{parent}\",\"root\":\"{next}\"}}", super::quoted(name)));
        }
        return packet(
            socket.get_mut(),
            1,
            &conflict(chunked, name, expected, current, parent, Some(next)),
        );
    }
    let publication = if chunked {
        super::chunked::publish(store_path, store, name, expected, next)?
    } else {
        let directory = super::references::directory(store_path, true)?;
        super::references::verify_generation(store, next)?;
        refs::publish_ref_checked(&directory, name, expected, next, |current| {
            if let Some(current) = current { super::references::verify_generation(store, current)?; }
            Ok(())
        })?
    };
    match publication {
        Publish::Published { current, .. } => {
            *base = current;
            packet(socket.get_mut(), 0, &format!("{{\"schema\":\"{schema}\",\"name\":{},\"committed\":true,\"unchanged\":false,\"parent\":\"{parent}\",\"root\":\"{current}\"}}", super::quoted(name)))
        }
        Publish::Conflict { expected, current } => packet(
            socket.get_mut(),
            1,
            &conflict(chunked, name, expected, current, parent, Some(next)),
        ),
    }
}

fn response(line: &str) -> io::Result<bool> {
    let (code, json) = line
        .split_once(' ')
        .ok_or_else(|| super::invalid("malformed control response"))?;
    if !json.starts_with('{') || !json.ends_with('}') {
        return Err(super::invalid("malformed control JSON envelope"));
    }
    match code {
        "0" => {
            super::line(json)?;
            Ok(true)
        }
        "1" => {
            super::line(json)?;
            Ok(false)
        }
        "2" => Err(io::Error::other(RemoteError(json.into()))),
        _ => Err(super::invalid("unknown control response status")),
    }
}
pub(crate) fn commit(
    point: &Path,
    upper: &Path,
    name: &str,
    expected: Option<ObjectId>,
) -> io::Result<bool> {
    commit_kind(point, upper, name, expected, false)
}
pub(crate) fn commit_chunked(point: &Path, upper: &Path, name: &str, expected: Option<ObjectId>) -> io::Result<bool> {
    commit_kind(point, upper, name, expected, true)
}
fn commit_kind(point: &Path, upper: &Path, name: &str, expected: Option<ObjectId>, chunked: bool) -> io::Result<bool> {
    let (mount, mount_id) = super::mounts::commit_mount(point)?;
    let mut socket = connect(upper, Duration::from_secs(120))?;
    let expected = expected
        .map(|id| id.to_string())
        .unwrap_or_else(|| "-".into());
    let verb = if chunked { "COMMIT-CHUNKED" } else { "COMMIT" };
    writeln!(socket.get_mut(), "{verb} {name} {expected}")?;
    socket.get_mut().flush()?;
    let ready = read_line(&mut socket)?;
    let Some(id) = ready.strip_prefix("READY ") else {
        return response(&ready);
    };
    if id
        .parse::<u64>()
        .map_err(|_| super::invalid("invalid ready mount ID"))?
        != mount_id
    {
        return Err(super::invalid(
            "control socket belongs to a different mounted view",
        ));
    }
    // SAFETY: mount is an owned directory descriptor. New mutations are frozen
    // and writable handles absent before draining prior kernel writes.
    if unsafe { syncfs(mount.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    writeln!(socket.get_mut(), "COMMIT")?;
    socket.get_mut().flush()?;
    response(&read_line(&mut socket)?)
}

fn connect(upper: &Path, timeout: Duration) -> io::Result<BufReader<UnixStream>> {
    if !fs::symlink_metadata(upper)?.is_dir() {
        return Err(super::invalid("upper must be a real directory"));
    }
    let upper = File::open(upper)?;
    let meta = upper.metadata()?;
    // SAFETY: getuid has no memory preconditions.
    let uid = unsafe { getuid() };
    if meta.uid() != uid || meta.mode() & 0o777 != 0o700 {
        return Err(super::invalid("private caller-owned upper required"));
    }
    let socket_path = PathBuf::from(format!("/proc/self/fd/{}/{}", upper.as_raw_fd(), SOCKET));
    let meta = fs::symlink_metadata(&socket_path)?;
    if !meta.file_type().is_socket() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(super::invalid(
            "private caller-owned control socket required",
        ));
    }
    let stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    Ok(BufReader::new(stream))
}

fn read_ahead_json(status: casfs_cli::overlay::MountReadAheadStatus) -> String {
    let limits = status.limits;
    let budget = status.budget;
    let counters = status.counters;
    format!(concat!(
        "{{\"limits\":{{\"bytes\":{},\"chunks\":{},\"workers\":{}}},",
        "\"current\":{{\"bytes\":{},\"chunks\":{},\"workers\":{}}},",
        "\"peak\":{{\"bytes\":{},\"chunks\":{},\"workers\":{}}},",
        "\"active_readers\":{},\"denied_buffers\":{},\"denied_workers\":{},",
        "\"reader_samples\":{{\"pending_bytes\":{},\"in_flight_bytes\":{},\"ready_bytes\":{},\"foreground_bytes\":{}}},",
        "\"explicit_requests\":{},\"adjacent_requests\":{},\"queued_ahead\":{},\"demand_loads\":{},\"unbuffered_reads\":{},\"prefetched_hits\":{},\"verified_ahead\":{},",
        "\"failed_ahead\":{},\"cancelled_chunks\":{},\"workers_started\":{},\"workers_joined\":{}}}"
    ), limits.max_bytes, limits.max_chunks, limits.max_workers,
       budget.reserved_bytes, budget.reserved_chunks, budget.workers,
       budget.peak_bytes, budget.peak_chunks, budget.peak_workers,
       status.readers, budget.denied_buffers, budget.denied_workers,
       status.pending_bytes, status.in_flight_bytes, status.ready_bytes, status.foreground_bytes,
       counters.explicit_requests, counters.adjacent_requests, counters.queued_ahead,
       counters.demand_loads, counters.unbuffered_reads, counters.prefetched_hits, counters.verified_ahead,
       counters.failed_ahead, counters.cancelled_chunks, counters.workers_started, counters.workers_joined)
}

pub(crate) fn status(point: &Path, upper: &Path) -> io::Result<bool> {
    let Some(mount_id) = super::mounts::mounted_id(point)? else {
        return super::mounts::status(point);
    };
    let mut socket = connect(upper, Duration::from_secs(3))?;
    writeln!(socket.get_mut(), "STATUS {mount_id}")?;
    socket.get_mut().flush()?;
    let reply = read_line(&mut socket)?;
    if super::mounts::mounted_id(point)? != Some(mount_id) {
        return Err(super::invalid("mount changed during status query"));
    }
    response(&reply)
}
