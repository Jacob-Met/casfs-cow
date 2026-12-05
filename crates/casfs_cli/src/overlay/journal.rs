//! Single-request regular edits. The old backing is never modified in place:
//! a read reply can retain its file descriptor beyond the Overlay mutex.
use super::{redo::{self, Edit, State}, *};
use casfs_core::{manifest::MetadataReadLimits, wal::{LockedWal, WalIdentity, WalLimits, WalSummary}};
use std::{fs::OpenOptions, os::{fd::AsRawFd, unix::fs::{FileExt, OpenOptionsExt}}};

pub(super) struct Journal {
    wal: LockedWal,
    limits: WalLimits,
    install_failed: bool,
}

pub(super) struct Stage {
    path: PathBuf,
    file: Option<File>,
}

impl Stage {
    pub(super) fn new(upper: &Path) -> io::Result<Self> {
        // There is one exclusive serialized Overlay per fresh private upper.
        let path = upper.join("journal-pending");
        let file = OpenOptions::new().create_new(true).read(true).write(true)
            .mode(0o600).open(&path)?;
        Ok(Self { path, file: Some(file) })
    }

    pub(super) fn fd(&self) -> &File { self.file.as_ref().expect("unpublished staging inode") }

    // Only a read-only description may escape through read_fd/read_span.
    // Open it before the WAL sync, while the temporary name is exclusively ours.
    fn seal(mut self) -> io::Result<Self> {
        let readable = File::open(&self.path)?;
        self.file = Some(readable);
        Ok(self)
    }

    pub(super) fn publish(mut self, target: &Path) -> io::Result<File> {
        fs::rename(&self.path, target)?;
        Ok(self.file.take().expect("published staging inode"))
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.file.is_some() { let _ = fs::remove_file(&self.path); }
    }
}

// Linux lseek offsets are signed. Select its 64-bit ABI on 32-bit Linux too.
extern "C" {
    #[cfg_attr(target_pointer_width = "64", link_name = "lseek")]
    #[cfg_attr(target_pointer_width = "32", link_name = "lseek64")]
    fn seek_extent(fd: i32, offset: i64, whence: i32) -> i64;
}

fn locate(file: &File, offset: u64, whence: i32) -> io::Result<u64> {
    let offset = i64::try_from(offset).map_err(|_| errno(27))?;
    loop {
        let result = unsafe { seek_extent(file.as_raw_fd(), offset, whence) };
        if result >= 0 { return Ok(result as u64); }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted { return Err(error); }
    }
}

fn copy_range(source: &File, destination: &File, mut pos: u64, end: u64) -> io::Result<()> {
    let mut buf = [0; 65536];
    while pos < end {
        let n = (end - pos).min(buf.len() as u64) as usize;
        source.read_exact_at(&mut buf[..n], pos)?;
        destination.write_all_at(&buf[..n], pos)?;
        pos += n as u64;
    }
    Ok(())
}

// Source must be an independent open description: SEEK_DATA/HOLE moves its
// file offset. dup/try_clone would also move an outstanding FUSE reply FD.
fn copy_sparse_upper(source: &File, destination: &File, extent: u64) -> io::Result<()> {
    const SEEK_DATA: i32 = 3;
    const SEEK_HOLE: i32 = 4;
    let eof = source.metadata()?.len();
    if extent > eof { return Err(redo::invalid()); }
    destination.set_len(extent)?;
    let mut pos = 0;
    while pos < extent {
        let data = match locate(source, pos, SEEK_DATA) {
            Ok(data) => data,
            Err(e) if e.raw_os_error() == Some(6) => break, // ENXIO: trailing hole.
            Err(e) => return Err(e),
        };
        if data < pos || data >= eof { return Err(redo::invalid()); }
        if data >= extent { break; }
        let hole = locate(source, data, SEEK_HOLE)?;
        if hole <= data || hole > eof { return Err(redo::invalid()); }
        pos = hole.min(extent);
        copy_range(source, destination, data, pos)?;
    }
    Ok(())
}

impl Overlay {
    /// Load the identity's exact local generation, then acquire the journal.
    /// Only a completely reconstructed view may be published to the mount.
    pub fn new_journaled(store: Store, upper: &Path, journal_dir: &Path,
                         identity: WalIdentity, limits: WalLimits, resume: bool) -> io::Result<Self> {
        if store.origin_enabled() || limits.max_record_bytes as usize <= redo::WRITE_HEADER {
            return Err(errno(22));
        }
        let upper_path = fs::canonicalize(upper)?;
        let journal_path = fs::canonicalize(journal_dir)?;
        if upper_path.starts_with(&journal_path) || journal_path.starts_with(&upper_path) {
            return Err(errno(22));
        }
        let base = Manifest::load_bounded(&store, identity.base, MetadataReadLimits::default())?;
        let mut view = Self::new(store, &base.manifest, upper)?;
        let wal = if resume {
            view.begin_replay()?;
            LockedWal::resume_with_state(
                journal_dir, identity, limits, &mut view,
                |v, _, body| v.replay_edit(body),
                |v, _| v.finish_replay(),
            )?
        } else {
            LockedWal::create_new(journal_dir, identity, limits)?
        };
        view.journal = Some(Journal { wal, limits, install_failed: false });
        Ok(view)
    }

    fn replay_edit(&mut self, body: &[u8]) -> io::Result<()> {
        let edit = redo::decode(body)?;
        let stage = self.prepare_edit(&edit)?;
        self.install_edit(&edit, stage, false)
    }

    /// Reconstruct a stopped local WAL's complete sealed prefix in a caller-owned,
    /// empty private upper. Return a detached V1 manifest and that prefix's
    /// summary. V1 preserves names, content, modes and aliases; timestamps and
    /// physical sparse allocation are outside its representation.
    ///
    /// Replay holds the journal lock for the scan, never trims a compatible
    /// EOF suffix, and leaves the upper unpublished. After a successful scan
    /// the export charges each reachable regular inode's logical size once,
    /// including unchanged lower files. If the total exceeds max_logical_bytes,
    /// it returns InvalidInput before snapshot installs any payload objects.
    /// This does not publish a named ref, store the resulting manifest, or
    /// verify untouched lower payloads. The manager owns those latter checks.
    pub fn export_journal(
        store: Store,
        upper: &Path,
        journal_dir: &Path,
        identity: WalIdentity,
        limits: WalLimits,
        max_logical_bytes: u64,
    ) -> io::Result<(Manifest, WalSummary)> {
        let (mut view, summary) = Self::replay_stopped(store, upper, journal_dir, identity, limits)?;
        let manifest = view.snapshot_with_budget(Some(max_logical_bytes))?;
        Ok((manifest, summary))
    }

    /// Check the complete sealed prefix of a stopped local journal against its
    /// exact V1 base. Only the fresh private upper is used for replay staging.
    /// A compatible tail remains on disk and is reported in the summary.
    /// Untouched lower files are statted for size, without verifying payloads.
    pub fn check_journal(
        store: Store,
        upper: &Path,
        journal_dir: &Path,
        identity: WalIdentity,
        limits: WalLimits,
    ) -> io::Result<(JournalViewCounts, WalSummary)> {
        let (view, summary) = Self::replay_stopped(store, upper, journal_dir, identity, limits)?;
        Ok((view.replayed_counts()?, summary))
    }

    fn replay_stopped(
        store: Store,
        upper: &Path,
        journal_dir: &Path,
        identity: WalIdentity,
        limits: WalLimits,
    ) -> io::Result<(Self, WalSummary)> {
        if store.origin_enabled() {
            return Err(errno(22));
        }
        let upper_path = fs::canonicalize(upper)?;
        let journal_path = fs::canonicalize(journal_dir)?;
        let overlaps = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
        if overlaps(&upper_path, &journal_path)
            || overlaps(&upper_path, store.object_directory())
            || overlaps(&journal_path, store.object_directory())
        {
            return Err(errno(22));
        }

        let base = Manifest::load_bounded(&store, identity.base, MetadataReadLimits::default())?;
        let mut view = Self::new(store, &base.manifest, upper)?;
        view.begin_replay()?;
        let summary = LockedWal::replay_existing(journal_dir, identity, limits, |_, body| {
            view.replay_edit(body)
        })?;
        view.finish_replay()?;
        Ok((view, summary))
    }

    fn replayed_counts(&self) -> io::Result<JournalViewCounts> {
        fn invalid() -> io::Error {
            io::Error::new(io::ErrorKind::InvalidData, "inconsistent journal view counts")
        }
        fn add(total: &mut u64, value: u64) -> io::Result<()> {
            *total = total.checked_add(value).ok_or_else(invalid)?;
            Ok(())
        }

        // The base is rooted, new names require reachable parents, and only
        // empty directories can be removed. The only retained unlinked files
        // have already been pruned. Count bindings without rebuilding paths.
        let mut counts = JournalViewCounts::default();
        let mut names = 0;
        for (&ino, node) in &self.nodes {
            let links = u64::try_from(node.links.len()).map_err(|_| invalid())?;
            if ino == ROOT {
                if links != 0 || !matches!(node.data, Data::Dir(_)) {
                    return Err(invalid());
                }
            } else if links == 0 {
                return Err(invalid());
            }
            add(&mut counts.inodes, 1)?;
            add(&mut counts.entries, links)?;
            match &node.data {
                Data::Dir(dir) => {
                    if links > 1 { return Err(invalid()); }
                    add(&mut counts.directory_entries, links)?;
                    add(&mut names, u64::try_from(dir.names.len()).map_err(|_| invalid())?)?;
                }
                Data::File(file) => {
                    add(&mut counts.regular_entries, links)?;
                    add(&mut counts.regular_inodes, 1)?;
                    add(&mut counts.logical_regular_bytes, self.logical_regular_len(ino, file)?)?;
                }
                Data::Link(_) => {
                    add(&mut counts.symlink_entries, links)?;
                    add(&mut counts.symlink_inodes, 1)?;
                }
            }
        }
        if names != counts.entries || !self.nodes.contains_key(&ROOT) { return Err(invalid()); }
        counts.alias_entries = names.checked_sub(counts.inodes - 1).ok_or_else(invalid)?;
        Ok(counts)
    }

    pub fn journal_status(&self) -> Option<(WalSummary, u64, bool)> {
        self.journal.as_ref().map(|j| (j.wal.summary(), j.wal.repaired_tail_bytes(),
            j.install_failed || j.wal.is_poisoned()))
    }

    pub(super) fn journal_health(&self) -> io::Result<()> {
        if self.journal.as_ref().is_some_and(|j| j.install_failed || j.wal.is_poisoned()) {
            return Err(errno(5));
        }
        Ok(())
    }

    pub(super) fn allow_namespace(&self) -> io::Result<()> {
        self.journal_health()?;
        if self.journal.is_some() { return Err(errno(95)); }
        Ok(())
    }

    fn prior_regular_state(&self, ino: u64) -> io::Result<State> {
        self.nodes.get(&ino).filter(|n| matches!(n.data, Data::File(_)))
            .map(State::from_node).ok_or_else(redo::invalid)
    }

    fn prepare_edit(&mut self, edit: &Edit<'_>) -> io::Result<Option<Stage>> {
        let (ino, prior, copy_bytes) = match *edit {
            Edit::Binding { op, ino, parent, name, .. } => {
                self.validate_journal_binding(op, ino, parent, name).map_err(|_| redo::invalid())?;
                return Ok(None);
            }
            Edit::Rename { plan, kinds, .. } => {
                self.validate_journal_rename(&plan, kinds)?;
                return Ok(None);
            }
            Edit::Create { ino, parent, name, .. } | Edit::Mkdir { ino, parent, name, .. }
            | Edit::Symlink { ino, parent, name, .. } => {
                self.child_path(parent, name).map_err(|_| redo::invalid())?;
                if ino != self.next_ino || ino.checked_add(1).is_none()
                    || self.directory(parent).map_err(|_| redo::invalid())?.names.contains_key(name) {
                    return Err(redo::invalid());
                }
                if !matches!(edit, Edit::Create { .. }) { return Ok(None); }
                return Ok(Some(Stage::new(&self.upper)?.seal()?));
            }
            Edit::Write { ino, prior, offset, state, data } => {
                let old = self.prior_regular_state(ino)?;
                if data.is_empty() || data.len() > redo::MAX_WRITE || state.mode != old.mode
                    || state.atime != old.atime || state.mtime != state.ctime
                    || offset.checked_add(data.len() as u64).is_none_or(|end| end > i64::MAX as u64) {
                    return Err(redo::invalid());
                }
                (ino, prior, Some(prior))
            }
            Edit::Set { ino, prior, size, flags, state } => {
                let old = self.prior_regular_state(ino)?;
                let resize = flags & redo::SIZE != 0;
                if size > i64::MAX as u64 || (!resize && size != prior)
                    || (flags & redo::MODE == 0 && state.mode != old.mode)
                    || (flags & redo::ATIME == 0 && state.atime != old.atime)
                    || (flags & redo::MTIME == 0 && state.mtime != if resize { state.ctime } else { old.mtime }) {
                    return Err(redo::invalid());
                }
                (ino, prior, resize.then_some(prior.min(size)))
            }
        };
        if self.file_stat(ino)?.0 != prior { return Err(redo::invalid()); }
        let Some(extent) = copy_bytes else { return Ok(None); };
        let stage = Stage::new(&self.upper)?;
        if extent > 0 {
            let regular = self.regular(ino)?;
            if matches!(regular.backing, Backing::Upper(_)) {
                // Pre-seal failure on a filesystem without extent seeking.
                let source = File::open(self.payload(ino))?;
                copy_sparse_upper(&source, stage.fd(), extent)?;
            } else {
                let source = match &regular.file {
                    Some(file) => file.try_clone()?,
                    None => self.open_backing(ino)?,
                };
                copy_range(&source, stage.fd(), 0, extent)?;
            }
        }
        match *edit {
            Edit::Write { offset, data, .. } => stage.fd().write_all_at(data, offset)?,
            Edit::Set { size, .. } => stage.fd().set_len(size)?,
            Edit::Create { .. } | Edit::Mkdir { .. } | Edit::Symlink { .. } | Edit::Rename { .. } | Edit::Binding { .. } =>
                unreachable!("namespace edits have no data-copy stage"),
        }
        Ok(Some(stage.seal()?))
    }

    fn install_edit(&mut self, edit: &Edit<'_>, stage: Option<Stage>, created_handle: bool) -> io::Result<()> {
        match *edit {
            Edit::Binding { op, ino, parent, now, name } => {
                self.install_journal_binding(op, ino, parent, name, now)?;
            }
            Edit::Rename { plan, detach_ns, move_ns, .. } => {
                self.install_journal_rename(&plan, detach_ns, move_ns)?;
            }
            Edit::Symlink { ino, parent, name, target, now } => {
                self.allocate_at(0o777, now, Data::Link(target.to_vec()))?;
                self.attach(parent, name, ino);
                self.nodes.get_mut(&parent).expect("validated parent").times.modify(now);
            }
            Edit::Mkdir { ino, parent, mode, now, name } => {
                self.allocate_at(u32::from(mode), now, Data::Dir(Directory {
                    parent, names: BTreeMap::new(),
                }))?;
                self.attach(parent, name, ino);
                self.nodes.get_mut(&parent).expect("validated parent").times.modify(now);
            }
            Edit::Create { ino, parent, mode, now, name } => {
                let file = stage.expect("create staged").publish(&self.payload(ino))?;
                self.allocate_at(u32::from(mode), now, Data::File(Regular {
                    recipe: None,
                extents: None,
                    backing: Backing::Upper(None),
                    file: created_handle.then_some(file),
                    retained: false,
                    lower_stat: None,
                    exact_fd: OnceCell::new(),
                    materialized: Cell::new(None),
                }))?;
                self.attach(parent, name, ino);
                self.nodes.get_mut(&parent).expect("validated parent").times.modify(now);
            }
            Edit::Write { ino, state, .. } | Edit::Set { ino, state, .. } => {
                if let Some(stage) = stage {
                    let file = stage.publish(&self.payload(ino))?;
                    let regular = self.regular_mut(ino);
                    regular.file = regular.file.is_some().then_some(file);
                    regular.backing = Backing::Upper(None);
                    regular.lower_stat = None;
                    regular.exact_fd.take();
                    regular.materialized.set(None);
                }
                state.install(self.nodes.get_mut(&ino).expect("validated regular inode"));
            }
        }
        Ok(())
    }

    fn transact(&mut self, edit: &Edit<'_>, created_handle: bool) -> io::Result<()> {
        self.ensure_mutable()?;
        let bytes = edit.encode();
        let j = self.journal.as_ref().expect("journal edit on opted-in overlay");
        if bytes.len() > j.limits.max_record_bytes as usize { return Err(errno(22)); }
        let summary = j.wal.summary();
        // The UWT1 frame has a fixed 40-byte header and a 20-byte seal.
        if summary.last_seq >= j.limits.max_records
            || j.limits.max_journal_bytes.saturating_sub(summary.valid_bytes) < bytes.len() as u64 + 60 {
            return Err(errno(28));
        }
        let stage = self.prepare_edit(edit)?;
        self.journal.as_mut().unwrap().wal.append(&bytes)?;
        let result = self.install_edit(edit, stage, created_handle);
        if result.is_err() { self.journal.as_mut().unwrap().install_failed = true; }
        result
    }

    pub(super) fn journal_binding(&mut self, op: redo::BindingOp, ino: u64,
                                  parent: u64, name: &[u8]) -> io::Result<()> {
        // Return the normal live errno before checking WAL quota. The same
        // preconditions on decoded records are reported as invalid data.
        self.validate_journal_binding(op, ino, parent, name)?;
        let edit = Edit::Binding { op, ino, parent, name, now: realtime_ns() };
        self.transact(&edit, false)
    }

    pub(super) fn journal_rename(&mut self, plan: namespace::RenamePlan<'_>) -> io::Result<()> {
        // The serial namespace dispatch has resolved both bindings. Replay
        // uses the same validation and exact clocks, including an orphaned
        // replacement target's ctime while a descriptor to it is still live.
        let detach_ns = plan.victim.map(|_| realtime_ns());
        let move_ns = realtime_ns();
        let kinds = self.rename_kinds(&plan)?;
        self.transact(&Edit::Rename { plan, kinds, detach_ns, move_ns }, false)
    }

    pub(super) fn journal_symlink(&mut self, parent: u64, name: &[u8], target: &[u8]) -> io::Result<()> {
        // Check the exact body budget before cloning even a valid long target
        // into an encoded frame. Names and targets are bounded Linux inputs.
        let cap = self.journal.as_ref().unwrap().limits.max_record_bytes as usize;
        if redo::SYMLINK_HEADER + name.len() + target.len() > cap { return Err(errno(22)); }
        let edit = Edit::Symlink { ino: self.next_ino, parent, name, target, now: realtime_ns() };
        self.transact(&edit, false)
    }

    pub(super) fn journal_mkdir(&mut self, parent: u64, name: &[u8], mode: u32) -> io::Result<()> {
        let edit = Edit::Mkdir { ino: self.next_ino, parent, name,
            mode: (mode & 0o7777) as u16, now: realtime_ns() };
        self.transact(&edit, false)
    }

    pub(super) fn journal_create(&mut self, parent: u64, name: &[u8], mode: u32) -> io::Result<u64> {
        let ino = self.next_ino;
        let edit = Edit::Create { ino, parent, name, mode: (mode & 0o7777) as u16, now: realtime_ns() };
        self.transact(&edit, true)?;
        Ok(ino)
    }

    pub(super) fn journal_write(&mut self, ino: u64, prior: u64, offset: u64, data: &[u8]) -> io::Result<usize> {
        let body_cap = self.journal.as_ref().unwrap().limits.max_record_bytes as usize;
        let count = data.len().min(redo::MAX_WRITE).min(body_cap - redo::WRITE_HEADER);
        if offset.checked_add(count as u64).is_none_or(|end| end > i64::MAX as u64) {
            return Err(errno(27));
        }
        let mut state = State::from_node(self.node(ino)?);
        state.ctime = realtime_ns();
        state.mtime = state.ctime;
        self.transact(&Edit::Write { ino, prior, offset, state, data: &data[..count] }, false)?;
        Ok(count)
    }

    /// One kernel SETATTR may combine all four updates. Ordinary mounts retain
    /// their preexisting truncate/chmod/timestamp semantics and error order.
    pub fn setattr_ino(&mut self, ino: u64, size: Option<u64>, mode: Option<u32>,
                       clear_mode: u32, atime_ns: Option<i64>, mtime_ns: Option<i64>) -> io::Result<()> {
        if self.journal.is_none() {
            let mode = match mode {
                Some(value) => Some(value),
                None if clear_mode != 0 => Some(self.inode_attr(ino)?.mode),
                None => None,
            };
            if let Some(size) = size { self.truncate_ino(ino, size)?; }
            if let Some(mode) = mode { self.chmod_ino(ino, mode & !clear_mode)?; }
            if atime_ns.is_some() || mtime_ns.is_some() { self.set_times_ino(ino, atime_ns, mtime_ns)?; }
            return Ok(());
        }
        self.ensure_mutable()?;
        let flags = u8::from(size.is_some()) * redo::SIZE
            | u8::from(mode.is_some() || clear_mode != 0) * redo::MODE
            | u8::from(atime_ns.is_some()) * redo::ATIME
            | u8::from(mtime_ns.is_some()) * redo::MTIME;
        if flags == 0 { return Ok(()); }
        if !matches!(self.node(ino)?.data, Data::File(_)) { return Err(errno(95)); }
        if size.is_some_and(|n| n > i64::MAX as u64) { return Err(errno(27)); }
        let prior = self.file_stat(ino)?.0;
        let mut state = State::from_node(self.node(ino)?);
        state.mode = ((mode.unwrap_or(u32::from(state.mode)) & !clear_mode) & 0o7777) as u16;
        state.ctime = realtime_ns();
        if let Some(value) = atime_ns { state.atime = value; }
        if let Some(value) = mtime_ns { state.mtime = value; }
        else if size.is_some() { state.mtime = state.ctime; }
        self.transact(&Edit::Set { ino, prior, size: size.unwrap_or(prior), flags, state }, false)
    }
}

#[cfg(test)]
mod tests;
