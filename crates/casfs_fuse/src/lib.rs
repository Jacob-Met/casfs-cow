//! Foreground Linux FUSE3 mount. Kernel requests are served serially. Data reads
//! borrow a backing file descriptor; kernel splice use is negotiated at mount.
//! Manifest v1 stores no timestamps. Initial lower inodes have Unix-epoch
//! timestamps. Later mtime/ctime and explicit atime/mtime are mount-local
//! nanoseconds; committing and remounting preserves the manifest's v1 scope.
mod copy_range;
mod directories;
mod paged_lower;
mod paged_source;
pub use paged_source::TypedMountLimits;
mod plus;
mod quota;
mod xattr;
pub use quota::MountQuotaLimits;
use casfs_cli::overlay::Overlay;
use casfs_core::paged::PagedTree;
use directories::Directories;
use paged_lower::PagedLower;
use std::{
    ffi::{c_void, CStr, CString},
    io::{self, ErrorKind},
    os::{
        raw::{c_char, c_int},
        unix::{ffi::OsStrExt, io::IntoRawFd},
    },
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    sync::{Arc, Mutex},
};

extern "C" {
    fn casfs_mount(
        state: *mut c_void,
        path: *const c_char,
        source: *const c_char,
        ready: *mut c_void,
        read_only: c_int,
    ) -> c_int;
    fn casfs_emit_name(filler: *mut c_void, name: *const c_char, ino: u64, next: u64) -> c_int;
}

enum State<'s> {
    Writable {
        overlay: Arc<Mutex<Overlay>>,
        directories: Directories,
        quota: quota::Quota,
    },
    Paged(PagedLower<'s>),
}

struct Dispatch<'a> {
    overlay: &'a mut Overlay,
    directories: &'a mut Directories,
    quota: &'a mut quota::Quota,
}

struct ReadyHook<'a> {
    callback: Option<&'a mut dyn FnMut() -> io::Result<()>>,
    error: Option<io::Error>,
}

// C borrows this hook for the synchronous mount call. Keep Rust error details
// here while libfuse unmounts and destroys its session on the error path.
#[no_mangle]
unsafe extern "C" fn casfs_ready(pointer: *mut c_void) -> c_int {
    let hook = &mut *pointer.cast::<ReadyHook<'_>>();
    let result = match hook.callback.take() {
        Some(callback) => catch_unwind(AssertUnwindSafe(callback))
            .unwrap_or_else(|_| Err(io::Error::other("mount readiness callback panicked"))),
        None => Err(io::Error::other("mount readiness callback invoked twice")),
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            hook.error = Some(error);
            -5 // EIO, used only to stop the native loop startup.
        }
    }
}

/// Run one foreground libfuse3 session. The commit control listener and the
/// kernel dispatcher take the same lock when they access the overlay.
pub fn mount(overlay: Arc<Mutex<Overlay>>, mountpoint: &Path) -> io::Result<()> {
    mount_with_ready(overlay, mountpoint, &mut || Ok(()))
}

/// Invoke `ready` once after the kernel mount is attached and before entering
/// the foreground request loop. The hook may pin mount identity with O_PATH.
/// Operations that need a FUSE reply must wait until the hook returns. An error
/// triggers session cleanup and is returned to the caller with its context.
pub fn mount_with_ready(
    overlay: Arc<Mutex<Overlay>>,
    mountpoint: &Path,
    ready: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    mount_with_ready_named(overlay, mountpoint, "casfs-cow", ready)
}

/// Recognize the legacy source or an exact lowercase 128-bit session identifier.
/// These bytes become the kernel mount source. Commas and other option syntax
/// must never enter the libfuse mount options.
pub fn is_mount_source(source: &[u8]) -> bool {
    source == b"casfs-cow"
        || source.strip_prefix(b"casfs-cow:").is_some_and(|token| {
            token.len() == 32 && token.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Run the same foreground session with a validated per-session kernel source.
/// A caller using the token for identity must generate a fresh unpredictable
/// value and compare it with the source of the actual visible mount.
pub fn mount_with_ready_named(
    overlay: Arc<Mutex<Overlay>>,
    mountpoint: &Path,
    source: &str,
    ready: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    mount_with_ready_named_quota(overlay, mountpoint, source, MountQuotaLimits::default(), ready)
}

/// Serve a manager-owned local overlay with optional limits on logical bytes
/// and live inodes. The FUSE dispatcher is the overlay's sole editing client.
/// Other holders of the shared lock may inspect, freeze or commit the view.
pub fn mount_with_ready_named_quota(
    overlay: Arc<Mutex<Overlay>>, mountpoint: &Path, source: &str, limits: MountQuotaLimits,
    ready: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let quota = if limits == MountQuotaLimits::default() {
        quota::Quota::default()
    } else {
        let view = overlay.lock().map_err(|_| io::Error::from_raw_os_error(5))?;
        quota::Quota::open(limits, &view)?
    };
    mount_session(
        State::Writable { overlay, directories: Directories::default(), quota },
        mountpoint, source, ready,
    )
}

/// Mount an immutable local paged generation. The caller retains its store for
/// this foreground session. Startup does not enumerate descendant metadata.
pub fn mount_paged_with_ready_named(
    tree: PagedTree<'_>,
    mountpoint: &Path,
    source: &str,
    ready: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    mount_session(State::Paged(PagedLower::new(tree)?), mountpoint, source, ready)
}

/// Serve a local CASFSTG1 root without enumerating it. Callers should pin
/// the root for the mount lifetime. Full graph validation is a separate operation.
pub fn mount_typed_paged_with_ready_named<'s>(
    tree: casfs_core::paged::typed::TypedPagedTree<'s>,
    mountpoint: &Path, source: &str, limits: TypedMountLimits,
    ready: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let tree = paged_source::Source::typed(tree, limits)?;
    mount_session(State::Paged(PagedLower::from_source(tree)?), mountpoint, source, ready)
}

fn mount_session(
    mut state: State<'_>,
    mountpoint: &Path,
    source: &str,
    ready: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    if !is_mount_source(source.as_bytes()) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid CASFS mount source",
        ));
    }
    let source = CString::new(source).map_err(|_| io::Error::from(ErrorKind::InvalidInput))?;
    let path = CString::new(mountpoint.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(ErrorKind::InvalidInput))?;
    let read_only = matches!(&state, State::Paged(_));
    let mut hook = ReadyHook {
        callback: Some(ready),
        error: None,
    };
    let code = unsafe {
        casfs_mount(
            (&mut state as *mut State<'_>).cast(),
            path.as_ptr(),
            source.as_ptr(),
            (&mut hook as *mut ReadyHook<'_>).cast(),
            c_int::from(read_only),
        )
    };
    let counts = match &state {
        State::Writable { directories, .. } => &directories.plus,
        State::Paged(lower) => &lower.plus,
    };
    if counts.requests != 0 {
        use std::io::Write;
        let _ = writeln!(std::io::stderr().lock(),
            r#"{{"schema":"casfs.fuse.readdirplus.v1","requests":{},"replies":{},"lookup_grants":{},"rollbacks":{},"stale_rows":{}}}"#,
            counts.requests, counts.replies, counts.lookup_grants, counts.rollbacks, counts.stale_rows);
    }
    if let State::Writable { directories, .. } = &state {
        directories.copy_range.report();
    }
    if let Some(error) = hook.error {
        return Err(error);
    }
    match code {
        0 => Ok(()),
        n if n < 0 => Err(io::Error::from_raw_os_error(-n)),
        n => Err(io::Error::new(
            ErrorKind::Other,
            format!("libfuse mount exited with status {n}"),
        )),
    }
}

fn errno(e: io::Error) -> c_int {
    e.raw_os_error().unwrap_or(match e.kind() {
        ErrorKind::NotFound => 2,
        ErrorKind::PermissionDenied => 13,
        ErrorKind::AlreadyExists => 17,
        ErrorKind::InvalidInput => 22,
        ErrorKind::Interrupted => 4,
        ErrorKind::Unsupported => 95,
        _ => 5,
    })
}

// The C adapter passes our private state pointer to a single dispatch thread. No alias
// survives a callback. A Rust panic must never unwind across the C boundary.
fn state_call(ctx: *mut c_void, f: impl FnOnce(&mut State<'_>) -> io::Result<c_int>) -> c_int {
    if ctx.is_null() {
        return -5;
    }
    match catch_unwind(AssertUnwindSafe(|| f(unsafe { &mut *ctx.cast::<State<'_>>() }))) {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => -errno(e),
        Err(_) => -5,
    }
}

fn call(ctx: *mut c_void, f: impl FnOnce(&mut Dispatch<'_>) -> io::Result<c_int>) -> c_int {
    dual_call(ctx, f, |_| Err(io::Error::from_raw_os_error(30)))
}

fn dual_call(
    ctx: *mut c_void,
    writable: impl FnOnce(&mut Dispatch<'_>) -> io::Result<c_int>,
    paged: impl FnOnce(&mut PagedLower<'_>) -> io::Result<c_int>,
) -> c_int {
    state_call(ctx, |state| match state {
        State::Writable { overlay, directories, quota } => {
            let mut overlay = overlay.lock().map_err(|_| io::Error::from_raw_os_error(5))?;
            writable(&mut Dispatch { overlay: &mut overlay, directories, quota })
        }
        State::Paged(lower) => paged(lower),
    })
}

#[no_mangle]
extern "C" fn casfs_is_readonly(ctx: *mut c_void) -> c_int {
    state_call(ctx, |state| Ok(c_int::from(matches!(state, State::Paged(_)))))
}

// Only namespace operations construct paths; descriptor and stat requests use inode IDs.
unsafe fn path<'a>(p: *const c_char) -> io::Result<&'a [u8]> {
    if p.is_null() {
        return Err(io::Error::from_raw_os_error(2));
    }
    CStr::from_ptr(p)
        .to_bytes()
        .strip_prefix(b"/")
        .ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))
}

#[repr(C)]
struct Attributes {
    ino: u64,
    nlink: u64,
    size: u64,
    blocks: u64,
    atime_ns: i64,
    mtime_ns: i64,
    ctime_ns: i64,
    mode: u32,
}
impl From<casfs_cli::overlay::Attr> for Attributes {
    fn from(a: casfs_cli::overlay::Attr) -> Self {
        Self {
            ino: a.ino,
            nlink: a.nlink,
            size: a.size,
            blocks: a.blocks,
            atime_ns: a.atime_ns,
            mtime_ns: a.mtime_ns,
            ctime_ns: a.ctime_ns,
            mode: a.mode,
        }
    }
}

#[no_mangle]
unsafe extern "C" fn casfs_lookup(
    ctx: *mut c_void,
    parent: u64,
    name: *const c_char,
    out: *mut Attributes,
) -> c_int {
    dual_call(ctx, |s| {
        out.write(
            s.overlay
                .lookup(parent, CStr::from_ptr(name).to_bytes())?
                .into(),
        );
        Ok(0)
    }, |s| {
        out.write(s.lookup(parent, CStr::from_ptr(name).to_bytes())?.into());
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_iattr(ctx: *mut c_void, ino: u64, out: *mut Attributes) -> c_int {
    dual_call(ctx, |s| {
        out.write(s.overlay.inode_attr(ino)?.into());
        Ok(0)
    }, |s| {
        out.write(s.inode_attr(ino)?.into());
        Ok(0)
    })
}
#[no_mangle]
extern "C" fn casfs_forget(ctx: *mut c_void, ino: u64, count: u64) -> c_int {
    dual_call(ctx, |s| {
        s.overlay.forget(ino, count)?;
        Ok(0)
    }, |s| {
        s.forget(ino, count)?;
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_make_path(
    ctx: *mut c_void,
    ino: u64,
    name: *const c_char,
    out: *mut u8,
    cap: usize,
) -> c_int {
    call(ctx, |s| {
        let bytes = if name.is_null() {
            s.overlay.inode_path(ino)?
        } else {
            s.overlay.child_path(ino, CStr::from_ptr(name).to_bytes())?
        };
        if bytes.len() + 2 > cap {
            return Err(io::Error::from_raw_os_error(36));
        }
        out.write(b'/');
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out.add(1), bytes.len());
        out.add(bytes.len() + 1).write(0);
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_iopen(ctx: *mut c_void, ino: u64, flags: c_int, out: *mut u64) -> c_int {
    dual_call(ctx, |s| {
        out.write(s.overlay.open_ino(ino, flags)?);
        Ok(0)
    }, |s| {
        out.write(s.open_ino(ino, flags)?);
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_create(
    ctx: *mut c_void,
    p: *const c_char,
    mode: u32,
    flags: c_int,
    out: *mut u64,
) -> c_int {
    call(ctx, |s| {
        let path = path(p)?;
        s.quota.reserve_binding(s.overlay, path, 0)?;
        out.write(s.overlay.create(path, mode, flags)?);
        Ok(0)
    })
}

#[no_mangle]
extern "C" fn casfs_close(ctx: *mut c_void, h: u64) -> c_int {
    dual_call(ctx, |s| {
        s.overlay.release(h)?;
        Ok(0)
    }, |s| {
        s.release(h)?;
        Ok(0)
    })
}

#[no_mangle]
unsafe extern "C" fn casfs_read_span(
    ctx: *mut c_void,
    h: u64,
    offset: u64,
    requested: usize,
    backing_offset: *mut u64,
    visible_count: *mut usize,
) -> c_int {
    let put = |(fd, start, count): (std::fs::File, u64, usize)| -> io::Result<c_int> {
        if count > requested
            || (count > 0 && start.saturating_add((count - 1) as u64) > i64::MAX as u64)
        {
            return Err(io::Error::other("invalid file read span"));
        }
        backing_offset.write(start);
        visible_count.write(count);
        Ok(fd.into_raw_fd())
    };
    dual_call(ctx,
        |s| put(s.overlay.read_span(h, offset, requested)?),
        |s| put(s.read_span(h, offset, requested)?),
    )
}

#[no_mangle]
unsafe extern "C" fn casfs_write(
    ctx: *mut c_void,
    h: u64,
    offset: u64,
    data: *const u8,
    len: usize,
    flags: c_int,
) -> c_int {
    call(ctx, |s| {
        let bytes = if len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(data, len)
        };
        let n = s.quota.write(s.overlay, h, offset, bytes, flags)?;
        c_int::try_from(n).map_err(|_| io::Error::from_raw_os_error(75))
    })
}

#[no_mangle]
extern "C" fn casfs_fallocate(ctx: *mut c_void, handle: u64, mode: i32,
                              offset: i64, len: i64) -> c_int {
    call(ctx, |s| {
        s.quota.fallocate(s.overlay, handle, mode, offset, len)?;
        Ok(0)
    })
}

#[no_mangle]
unsafe extern "C" fn casfs_seek_extent(ctx: *mut c_void, handle: u64, offset: i64,
                                       whence: i32, result: *mut i64) -> c_int {
    let reply = |position| { result.write(position); Ok(0) };
    dual_call(ctx,
        |s| reply(s.overlay.seek_extent(handle, offset, whence)?),
        |lower| reply(lower.seek_extent(handle, offset, whence)?))
}

#[no_mangle]
extern "C" fn casfs_copy_file_range(
    ctx: *mut c_void,
    source_ino: u64, source_handle: u64, source_offset: i64,
    destination_ino: u64, destination_handle: u64, destination_offset: i64,
    len: usize, flags: c_int,
) -> c_int {
    call(ctx, |dispatch| {
        let counters = &mut dispatch.directories.copy_range;
        counters.requests = counters.requests.saturating_add(1);
        let source = copy_range::Endpoint::new(source_ino, source_handle, source_offset)?;
        let destination = copy_range::Endpoint::new(destination_ino, destination_handle, destination_offset)?;
        let copied = copy_range::copy(dispatch.overlay, dispatch.quota, source, destination, len, flags)?;
        if copied != 0 {
            counters.copied_requests = counters.copied_requests.saturating_add(1);
            counters.bytes = counters.bytes.saturating_add(copied as u64);
        }
        Ok(copied as c_int) // Both the immutable and buffered replies fit a signed int.
    })
}

#[no_mangle]
extern "C" fn casfs_sync(ctx: *mut c_void, h: u64, data_only: c_int) -> c_int {
    dual_call(ctx, |s| {
        s.overlay.sync(h, data_only != 0)?;
        Ok(0)
    }, |s| {
        s.sync(h, data_only != 0)?;
        Ok(0)
    })
}

#[no_mangle]
unsafe extern "C" fn casfs_readlink(ctx: *mut c_void, ino: u64, out: *mut u8, len: usize) -> c_int {
    let put = |target: Vec<u8>| -> io::Result<c_int> {
        if target.len() >= len {
            return Err(io::Error::from_raw_os_error(36));
        }
        std::ptr::copy_nonoverlapping(target.as_ptr(), out, target.len());
        out.add(target.len()).write(0);
        Ok(0)
    };
    dual_call(ctx, |s| put(s.overlay.readlink_ino(ino)?), |s| put(s.readlink_ino(ino)?))
}

#[no_mangle]
unsafe extern "C" fn casfs_mkdir(ctx: *mut c_void, p: *const c_char, mode: u32) -> c_int {
    call(ctx, |s| {
        let path = path(p)?;
        s.quota.reserve_binding(s.overlay, path, 0)?;
        s.overlay.mkdir(path, mode)?;
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_symlink(
    ctx: *mut c_void,
    target: *const c_char,
    p: *const c_char,
) -> c_int {
    call(ctx, |s| {
        let path = path(p)?;
        let target = CStr::from_ptr(target).to_bytes();
        s.quota.reserve_binding(s.overlay, path, target.len() as u64)?;
        s.overlay.symlink(target, path)?;
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_link(ctx: *mut c_void, old: *const c_char, new: *const c_char) -> c_int {
    call(ctx, |s| {
        s.overlay.link(path(old)?, path(new)?)?;
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_rename(
    ctx: *mut c_void,
    old: *const c_char,
    new: *const c_char,
    flags: u32,
) -> c_int {
    call(ctx, |s| {
        s.overlay.rename(path(old)?, path(new)?, flags)?;
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_unlink(ctx: *mut c_void, p: *const c_char) -> c_int {
    call(ctx, |s| {
        s.overlay.unlink(path(p)?)?;
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_rmdir(ctx: *mut c_void, p: *const c_char) -> c_int {
    call(ctx, |s| {
        s.overlay.rmdir(path(p)?)?;
        Ok(0)
    })
}
#[repr(C)]
struct AttributeChanges {
    size: u64,
    atime_ns: i64,
    mtime_ns: i64,
    mode: u32,
    clear_mode: u32,
    set_size: u8,
    set_mode: u8,
    set_atime: u8,
    set_mtime: u8,
}

#[no_mangle]
unsafe extern "C" fn casfs_setattr(
    ctx: *mut c_void,
    ino: u64,
    changes: *const AttributeChanges,
) -> c_int {
    call(ctx, |s| {
        let c = &*changes;
        // Keep one kernel metadata operation under the same overlay lock, so a
        // commit cannot freeze the namespace between size/mode/time updates.
        if c.set_size != 0 {
            s.quota.reserve_resize(s.overlay, ino, c.size)?;
        }
        s.overlay.setattr_ino(
            ino,
            (c.set_size != 0).then_some(c.size),
            (c.set_mode != 0).then_some(c.mode),
            c.clear_mode,
            (c.set_atime != 0).then_some(c.atime_ns),
            (c.set_mtime != 0).then_some(c.mtime_ns),
        )?;
        Ok(0)
    })
}
#[no_mangle]
unsafe extern "C" fn casfs_opendir(ctx: *mut c_void, ino: u64, out: *mut u64) -> c_int {
    dual_call(ctx, |s| {
        let mut capture = s.directories.capture(ino);
        s.overlay.visit_dir_ino(ino, |name, entry| capture.visit(name, entry))?;
        let snapshot = capture.finish();
        let h = s.overlay.open_dir_ino(ino)?;
        s.directories.insert(h, snapshot);
        out.write(h);
        Ok(0)
    }, |s| {
        out.write(s.opendir(ino)?);
        Ok(0)
    })
}

#[no_mangle]
extern "C" fn casfs_readdir(ctx: *mut c_void, h: u64, offset: u64, filler: *mut c_void) -> c_int {
    // V1 retains its immutable handle snapshot. The paged backend routes one
    // leaf by ordinal and never materializes a whole-directory name table.
    state_call(ctx, |state| {
        match state {
            State::Writable { directories, .. } => directories.emit(h, offset, |name, ino, next| unsafe {
                casfs_emit_name(filler, name, ino, next) == 0
            })?,
            State::Paged(lower) => {
                let mut invalid_name = false;
                lower.readdir(h, offset, |name, ino, next| {
                    if name.len() > 255 || name.contains(&0) {
                        invalid_name = true;
                        return false;
                    }
                    let mut terminated = [0u8; 256];
                    terminated[..name.len()].copy_from_slice(name);
                    unsafe { casfs_emit_name(filler, terminated.as_ptr().cast(), ino, next) == 0 }
                })?;
                if invalid_name {
                    return Err(io::Error::new(ErrorKind::InvalidData, "invalid directory reply name"));
                }
            }
        }
        Ok(0)
    })
}
/// READDIRPLUS is disabled for origin-backed V1 views: their manifest has
/// no file sizes, so a names-only walk must not fetch remote regular data.
#[no_mangle]
extern "C" fn casfs_wants_plus(ctx: *mut c_void) -> c_int {
    dual_call(ctx, |s| Ok(i32::from(s.overlay.directory_plus_enabled())), |_| Ok(1))
}

#[no_mangle]
extern "C" fn casfs_readdirplus(ctx: *mut c_void, req: *mut c_void, parent: u64,
                               handle: u64, offset: u64, size: usize) -> c_int {
    let mut page = match plus::Page::new(req, size) {
        Ok(page) => page,
        Err(e) => return -errno(e),
    };
    state_call(ctx, |state| match state {
        State::Writable { directories, overlay, .. } => {
            let mut overlay = overlay.lock().map_err(|_| io::Error::from_raw_os_error(5))?;
            let mut counters = std::mem::take(&mut directories.plus);
            let rc = page.deliver(|page| directories.visit_plus(parent, handle, offset, |name, ino, cookie| {
                if !page.fits(name)? { return Ok(false); }
                let dot = matches!(name.to_bytes(), b"." | b"..");
                // A snapshot name that was removed or replaced can still be
                // returned as a dirent, but must not enter the kernel dcache.
                let attr = if dot {
                    match overlay.inode_attr(ino) {
                        Ok(attr) => Some(attr),
                        Err(e) if e.raw_os_error() == Some(116) => None,
                        Err(e) => return Err(e),
                    }
                } else {
                    overlay.lookup_snapshot(parent, name.to_bytes(), ino)?
                };
                page.add(name, ino, cookie, attr, !dot && attr.is_some())?;
                Ok(true)
            }), &mut counters);
            directories.plus = counters;
            page.rollback(|ino| { let _ = overlay.forget(ino, 1); });
            Ok(rc)
        }
        State::Paged(lower) => {
            let mut counters = std::mem::take(&mut lower.plus);
            let rc = page.deliver(|page| lower.fill_plus(parent, handle, offset, page), &mut counters);
            lower.plus = counters;
            page.rollback(|ino| { let _ = lower.forget(ino, 1); });
            Ok(rc)
        }
    })
}

#[no_mangle]
extern "C" fn casfs_closedir(ctx: *mut c_void, h: u64) -> c_int {
    dual_call(ctx, |s| {
        s.directories.close(h)?;
        s.overlay.release(h)?;
        Ok(0)
    }, |s| {
        s.closedir(h)?;
        Ok(0)
    })
}

#[cfg(test)]
mod mount_source_tests {
    use super::is_mount_source;

    #[test]
    fn kernel_source_has_a_single_unambiguous_spelling() {
        assert!(is_mount_source(b"casfs-cow"));
        assert!(is_mount_source(
            b"casfs-cow:0123456789abcdef0123456789abcdef"
        ));
        for invalid in [
            &b"casfs-cow:"[..],
            b"casfs-cow:0123456789abcdef0123456789abcde",
            b"casfs-cow:0123456789abcdef0123456789abcdef0",
            b"casfs-cow:0123456789abcdef0123456789abcdeF",
            b"casfs-cow:0123456789abcdef0123456789abcde,",
            b"casfs-cow,allow_other",
            b"other:0123456789abcdef0123456789abcdef",
        ] {
            assert!(!is_mount_source(invalid));
        }
    }
}
