use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RenamePlan<'a> {
    pub(super) ino: u64,
    pub(super) from: u64,
    pub(super) source: &'a [u8],
    pub(super) to: u64,
    pub(super) dest: &'a [u8],
    pub(super) victim: Option<u64>,
    pub(super) flags: u32,
}

pub(super) fn component(name: &[u8]) -> io::Result<()> {
    if name.len() > 255 {
        return Err(errno(36));
    }
    if name.is_empty() || name == b"." || name == b".." || name.contains(&0) || name.contains(&b'/')
    {
        return Err(errno(22));
    }
    Ok(())
}

pub(super) fn symlink_target(target: &[u8]) -> io::Result<()> {
    if target.is_empty() || target.contains(&0) { return Err(errno(22)); }
    if target.len() > 4095 { return Err(errno(36)); }
    Ok(())
}

impl Overlay {
    pub(super) fn directory(&self, ino: u64) -> io::Result<&Directory> {
        match &self.node(ino)?.data {
            Data::Dir(d) => Ok(d),
            _ => Err(errno(20)),
        }
    }

    fn directory_mut(&mut self, ino: u64) -> &mut Directory {
        match &mut self.nodes.get_mut(&ino).unwrap().data {
            Data::Dir(d) => d,
            _ => unreachable!("validated directory"),
        }
    }

    pub(super) fn resolve(&self, path: &[u8]) -> io::Result<u64> {
        if path.is_empty() {
            return Ok(ROOT);
        }
        if path.len() > 4095 {
            return Err(errno(36));
        }
        let mut ino = ROOT;
        for name in path.split(|&b| b == b'/') {
            component(name)?;
            ino = *self
                .directory(ino)?
                .names
                .get(name)
                .ok_or_else(|| errno(2))?;
        }
        Ok(ino)
    }

    pub(super) fn parent<'a>(&self, path: &'a [u8]) -> io::Result<(u64, &'a [u8])> {
        if path.is_empty() {
            return Err(errno(16));
        }
        if path.len() > 4095 {
            return Err(errno(36));
        }
        let (dir, name) = match path.iter().rposition(|&b| b == b'/') {
            Some(0) => return Err(errno(22)),
            Some(at) => (&path[..at], &path[at + 1..]),
            None => (&[][..], path),
        };
        component(name)?;
        let parent = self.resolve(dir)?;
        self.directory(parent)?;
        Ok((parent, name))
    }

    pub(super) fn vacant<'a>(&self, path: &'a [u8]) -> io::Result<(u64, &'a [u8])> {
        let (dir, name) = self.parent(path)?;
        if self.directory(dir)?.names.contains_key(name) {
            return Err(errno(17));
        }
        Ok((dir, name))
    }

    pub(super) fn attach(&mut self, dir: u64, name: &[u8], ino: u64) {
        let name = Name::from(name);
        self.directory_mut(dir).names.insert(name.clone(), ino);
        self.nodes
            .get_mut(&ino)
            .unwrap()
            .links
            .insert((dir, name));
    }

    pub(super) fn attach_live(&mut self, dir: u64, name: &[u8], ino: u64) {
        self.attach(dir, name, ino);
        self.touch_binding(dir, ino, realtime_ns());
    }

    fn touch_binding(&mut self, dir: u64, ino: u64, now: i64) {
        self.nodes.get_mut(&dir).unwrap().times.modify(now);
        self.nodes.get_mut(&ino).unwrap().times.changed = now;
    }

    // Remove any last physical payload before changing the visible directory.
    fn detach(&mut self, dir: u64, name: &[u8], ino: u64, timestamp: Option<i64>) -> io::Result<()> {
        let n = &self.nodes[&ino];
        let retain = self.replay_orphans.is_some() && n.links.len() == 1
            && matches!(n.data, Data::File(_));
        let dead = !retain && n.links.len() == 1 && n.opens == 0 && n.lookups == 0;
        if retain {
            let orphans = self.replay_orphans.as_mut().unwrap();
            orphans.try_reserve(1).map_err(io::Error::other)?;
            orphans.push(ino);
        }
        if dead {
            self.remove_payload(ino)?;
        }
        let (name, child) = self.directory_mut(dir).names.remove_entry(name)
            .expect("validated detach source");
        debug_assert_eq!(child, ino);
        let now = timestamp.unwrap_or_else(realtime_ns);
        self.touch_binding(dir, ino, now);
        self.nodes
            .get_mut(&ino)
            .unwrap()
            .links
            .remove((dir, name));
        if dead {
            self.nodes.remove(&ino);
        }
        Ok(())
    }

    pub fn readdir(&self, path: &[u8]) -> io::Result<Vec<(Vec<u8>, u64)>> {
        self.readdir_ino(self.resolve(path)?)
    }

    pub fn readdir_ino(&self, ino: u64) -> io::Result<Vec<(Vec<u8>, u64)>> {
        let mut entries = Vec::new();
        self.visit_dir_ino(ino, |name, child| {
            entries.push((name.to_vec(), child));
            Ok(())
        })?;
        Ok(entries)
    }

    /// Visit one directory in byte-name order without cloning its names.
    ///
    /// The visitor receives borrowed names, including `.` and `..` for an
    /// attached directory. A detached directory has no entries, matching
    /// `readdir_ino`. Read access time is recorded before the first callback,
    /// including an empty directory or a visitor that returns an error.
    /// Returning an error stops traversal immediately and preserves that error.
    pub fn visit_dir_ino(
        &self,
        ino: u64,
        mut visitor: impl FnMut(&[u8], u64) -> io::Result<()>,
    ) -> io::Result<()> {
        let dir = self.directory(ino)?;
        if self.journal.is_none() { self.node(ino)?.times.read(); }
        if ino != ROOT && self.node(ino)?.links.is_empty() {
            return Ok(());
        }
        visitor(b".", ino)?;
        visitor(b"..", dir.parent)?;
        for (name, &child) in &dir.names {
            visitor(name, child)?;
        }
        Ok(())
    }

    pub fn mkdir(&mut self, path: &[u8], mode: u32) -> io::Result<()> {
        self.ensure_mutable()?;
        let (dir, name) = self.vacant(path)?;
        if self.journal.is_some() {
            return self.journal_mkdir(dir, name, mode);
        }
        let ino = self.allocate(
            mode,
            Data::Dir(Directory {
                parent: dir,
                names: BTreeMap::new(),
            }),
        )?;
        self.attach_live(dir, name, ino);
        Ok(())
    }

    pub fn symlink(&mut self, target: &[u8], path: &[u8]) -> io::Result<()> {
        self.ensure_mutable()?;
        symlink_target(target)?;
        let (dir, name) = self.vacant(path)?;
        if self.journal.is_some() {
            return self.journal_symlink(dir, name, target);
        }
        let ino = self.allocate(0o777, Data::Link(target.to_vec()))?;
        self.attach_live(dir, name, ino);
        Ok(())
    }

    pub fn readlink(&self, path: &[u8]) -> io::Result<Vec<u8>> {
        self.readlink_ino(self.resolve(path)?)
    }

    pub fn readlink_ino(&self, ino: u64) -> io::Result<Vec<u8>> {
        match &self.node(ino)?.data {
            Data::Link(bytes) => {
                if self.journal.is_none() { self.node(ino)?.times.read(); }
                Ok(bytes.clone())
            }
            _ => Err(errno(22)),
        }
    }

    pub fn link(&mut self, old: &[u8], new: &[u8]) -> io::Result<()> {
        self.ensure_mutable()?;
        let ino = self.resolve(old)?;
        let (dir, name) = self.vacant(new)?;
        if self.journal.is_some() {
            return self.journal_binding(redo::BindingOp::Link, ino, dir, name);
        }
        if matches!(self.nodes[&ino].data, Data::Dir(_)) {
            return Err(errno(1));
        }
        self.attach_live(dir, name, ino);
        Ok(())
    }

    pub fn unlink(&mut self, path: &[u8]) -> io::Result<()> {
        self.ensure_mutable()?;
        let (dir, name) = self.parent(path)?;
        let ino = *self
            .directory(dir)?
            .names
            .get(name)
            .ok_or_else(|| errno(2))?;
        if self.journal.is_some() {
            let op = match self.node(ino)?.data {
                Data::Link(_) => redo::BindingOp::UnlinkSymlink,
                _ => redo::BindingOp::Unlink,
            };
            return self.journal_binding(op, ino, dir, name);
        }
        if matches!(self.nodes[&ino].data, Data::Dir(_)) {
            return Err(errno(21));
        }
        self.detach(dir, name, ino, None)
    }

    pub(super) fn validate_journal_binding(&self, op: redo::BindingOp, ino: u64,
                                           parent: u64, name: &[u8]) -> io::Result<()> {
        // Also validate reachability and the full path bound on replay.
        self.child_path(parent, name)?;
        let target = self.node(ino)?;
        match (op, &target.data) {
            (redo::BindingOp::RemoveDir, Data::Dir(dir)) => {
                if !dir.names.is_empty() { return Err(errno(39)); }
            }
            (redo::BindingOp::RemoveDir, Data::File(_)) => return Err(errno(20)),
            (redo::BindingOp::Link | redo::BindingOp::Unlink, Data::File(_))
            | (redo::BindingOp::UnlinkSymlink, Data::Link(_)) => {}
            _ => return Err(errno(95)),
        }
        if target.links.is_empty() { return Err(errno(2)); }
        let binding = self.directory(parent)?.names.get(name).copied();
        match op {
            redo::BindingOp::Link if binding.is_some() => Err(errno(17)),
            redo::BindingOp::Unlink | redo::BindingOp::UnlinkSymlink | redo::BindingOp::RemoveDir if binding != Some(ino) => Err(errno(2)),
            _ => Ok(()),
        }
    }

    pub(super) fn install_journal_binding(&mut self, op: redo::BindingOp, ino: u64,
                                          parent: u64, name: &[u8], now: i64) -> io::Result<()> {
        match op {
            redo::BindingOp::Link => {
                self.attach(parent, name, ino);
                self.touch_binding(parent, ino, now);
                Ok(())
            }
            redo::BindingOp::Unlink | redo::BindingOp::UnlinkSymlink | redo::BindingOp::RemoveDir =>
                self.detach(parent, name, ino, Some(now)),
        }
    }

    pub fn rmdir(&mut self, path: &[u8]) -> io::Result<()> {
        self.ensure_mutable()?;
        let (dir, name) = self.parent(path)?;
        let ino = *self
            .directory(dir)?
            .names
            .get(name)
            .ok_or_else(|| errno(2))?;
        if self.journal.is_some() {
            return self.journal_binding(redo::BindingOp::RemoveDir, ino, dir, name);
        }
        if !self.directory(ino)?.names.is_empty() {
            return Err(errno(39));
        }
        self.detach(dir, name, ino, None)
    }

    /// Ordinary rename, RENAME_NOREPLACE and local RENAME_EXCHANGE. A removed lower name remains
    /// absent in this view because directory maps include the initial lower names.
    pub fn rename(&mut self, old: &[u8], new: &[u8], flags: u32) -> io::Result<()> {
        self.ensure_mutable()?;
        const EXCHANGE: u32 = 2;
        if flags & EXCHANGE != 0 && flags != EXCHANGE {
            return Err(errno(22));
        }
        if flags > EXCHANGE || flags == EXCHANGE && self.journal.is_some() {
            return Err(errno(95));
        }
        let (from, source) = self.parent(old)?;
        let ino = *self
            .directory(from)?
            .names
            .get(source)
            .ok_or_else(|| errno(2))?;
        let (to, dest) = self.parent(new)?;
        let victim = self.directory(to)?.names.get(dest).copied();
        let plan = RenamePlan { ino, from, source, to, dest, victim, flags };
        if flags == EXCHANGE { return self.exchange(&plan); }
        if !self.check_rename(&plan, self.journal.is_some())? {
            return Ok(());
        }
        if self.journal.is_some() {
            return self.journal_rename(plan);
        }
        self.install_rename(&plan, None, None)
    }

    // Returns false for an ordinary same-inode no-op. Nothing has changed yet.
    fn check_rename(&self, plan: &RenamePlan<'_>, journaled: bool) -> io::Result<bool> {
        let RenamePlan { ino, to, victim, flags, .. } = *plan;
        let source = self.node(ino)?;
        let target = victim.map(|id| self.node(id)).transpose()?;
        if journaled && (matches!(source.data, Data::Dir(_))
            || target.is_some_and(|n| matches!(n.data, Data::Dir(_)))) {
            return Err(errno(95));
        }
        if flags == 1 && victim.is_some() {
            return Err(errno(17));
        }
        if victim == Some(ino) {
            return Ok(false);
        }
        let is_dir = matches!(source.data, Data::Dir(_));
        if is_dir { self.check_move_parent(ino, to)?; }
        if let Some(target) = target {
            match (is_dir, &target.data) {
                (false, Data::Dir(_)) => return Err(errno(21)),
                (true, Data::Dir(d)) if !d.names.is_empty() => return Err(errno(39)),
                (true, Data::Dir(_)) => {}
                (true, _) => return Err(errno(20)),
                _ => {}
            }
        }
        Ok(true)
    }

    fn check_move_parent(&self, ino: u64, mut parent: u64) -> io::Result<()> {
        while parent != ROOT {
            if parent == ino { return Err(errno(22)); }
            parent = self.directory(parent)?.parent;
        }
        Ok(())
    }

    // Both bindings must exist. Complete all fallible validation first, then
    // replace both edges under the overlay lock. Neither inode loses its last
    // link, so no payload is reaped and all open descriptions keep identity.
    fn exchange(&mut self, plan: &RenamePlan<'_>) -> io::Result<()> {
        let RenamePlan { from, source, to, dest, ino, victim, .. } = *plan;
        let other = victim.ok_or_else(|| errno(2))?;
        if ino == other { return Ok(()); }
        if from != to {
            if matches!(self.node(ino)?.data, Data::Dir(_)) { self.check_move_parent(ino, to)?; }
            if matches!(self.node(other)?.data, Data::Dir(_)) { self.check_move_parent(other, from)?; }
        }
        let old = self.directory(from)?.names.get_key_value(source).expect("live source").0.clone();
        let new = self.directory(to)?.names.get_key_value(dest).expect("live destination").0.clone();
        *self.directory_mut(from).names.get_mut(source).expect("live source") = other;
        *self.directory_mut(to).names.get_mut(dest).expect("live destination") = ino;
        let now = realtime_ns();
        self.move_binding(ino, (from, old.clone()), (to, new.clone()), now);
        self.move_binding(other, (to, new), (from, old), now);
        self.nodes.get_mut(&from).unwrap().times.modify(now);
        self.nodes.get_mut(&to).unwrap().times.modify(now);
        Ok(())
    }

    fn move_binding(&mut self, ino: u64, source: (u64, Name), dest: (u64, Name), now: i64) {
        let node = self.nodes.get_mut(&ino).expect("live rename inode");
        if let Data::Dir(dir) = &mut node.data { dir.parent = dest.0; }
        node.links.replace(source, dest);
        node.times.changed = now;
    }

    pub(super) fn rename_kinds(&self, plan: &RenamePlan<'_>) -> io::Result<Option<redo::RenameKinds>> {
        let kind = |ino| match &self.node(ino)?.data {
            Data::File(_) => Ok(redo::RenameKind::Regular),
            Data::Link(_) => Ok(redo::RenameKind::Symlink),
            Data::Dir(_) => Err(errno(95)),
        };
        let kinds = redo::RenameKinds {
            source: kind(plan.ino)?, victim: plan.victim.map(kind).transpose()?,
        };
        // A regular-only move always retains its historical tag 4 encoding.
        Ok(kinds.involves_symlink().then_some(kinds))
    }

    pub(super) fn validate_journal_rename(&self, plan: &RenamePlan<'_>,
                                         kinds: Option<redo::RenameKinds>) -> io::Result<()> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid journal rename");
        // Parent identities and raw names must describe live, representable
        // paths with exactly the bindings the original transaction consumed.
        self.child_path(plan.from, plan.source).map_err(|_| invalid())?;
        self.child_path(plan.to, plan.dest).map_err(|_| invalid())?;
        if self.rename_kinds(plan).map_err(|_| invalid())? != kinds || plan.flags > 1
            || self.directory(plan.from)?.names.get(plan.source) != Some(&plan.ino)
            || self.directory(plan.to)?.names.get(plan.dest).copied() != plan.victim
            || !self.check_rename(plan, true).map_err(|_| invalid())?
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn install_journal_rename(&mut self, plan: &RenamePlan<'_>,
        detach_ns: Option<i64>, move_ns: i64) -> io::Result<()> {
        if detach_ns.is_some() != plan.victim.is_some() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "inconsistent rename timestamps"));
        }
        self.install_rename(plan, detach_ns, Some(move_ns))
    }

    fn install_rename(&mut self, plan: &RenamePlan<'_>, detach_ns: Option<i64>,
        move_ns: Option<i64>) -> io::Result<()> {
        let RenamePlan { from, source, to, dest, ino, victim, .. } = *plan;
        if let Some(target) = victim {
            self.detach(to, dest, target, detach_ns)?;
        }
        let (source_name, child) = self.directory_mut(from).names.remove_entry(source)
            .expect("validated rename source");
        debug_assert_eq!(child, ino);
        let dest_name = if source_name.as_ref() == dest {
            source_name.clone()
        } else {
            Name::from(dest)
        };
        self.directory_mut(to).names.insert(dest_name.clone(), ino);
        let now = move_ns.unwrap_or_else(realtime_ns);
        self.move_binding(ino, (from, source_name), (to, dest_name), now);
        self.nodes.get_mut(&from).unwrap().times.modify(now);
        self.nodes.get_mut(&to).unwrap().times.modify(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_replay_retains_only_last_link_regulars_until_final_prune() -> io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!("casfs-rename-plan-{}-{}",
            std::process::id(), SERIAL.fetch_add(1, Ordering::Relaxed)));
        DirBuilder::new().mode(0o700).create(&root)?;
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        let _cleanup = Cleanup(root.clone());
        let upper = root.join("upper");
        fs::create_dir(&upper)?;
        let objects = root.join("objects");
        fs::create_dir(&objects)?;
        let store = Store::open(&objects)?;
        let empty = Manifest::from_entries(0o700, Vec::new())?;
        let mut v = Overlay::new(store, &empty, &upper)?;
        for name in [&b"source"[..], b"victim"] {
            let h = v.create(name, 0o600, 2)?;
            v.write(h, 0, name)?;
            v.release(h)?;
        }
        v.mkdir(b"dir", 0o700)?;
        v.rename(b"source", b"dir/\xff", 0)?;
        let source_dir = v.resolve(b"dir")?;
        let source = v.resolve(b"dir/\xff")?;
        let victim = v.resolve(b"victim")?;
        let payload = v.payload(victim);
        let plan = RenamePlan { ino: source, from: source_dir, source: b"\xff",
            to: ROOT, dest: b"victim", victim: Some(victim), flags: 0 };
        v.begin_replay()?;
        let stale = RenamePlan { victim: None, ..plan };
        assert_eq!(v.validate_journal_rename(&stale, None).unwrap_err().kind(),
                   io::ErrorKind::InvalidData);
        v.validate_journal_rename(&plan, None)?;
        v.install_journal_rename(&plan, Some(-79), 32)?;
        assert_eq!(v.resolve(b"victim")?, source);
        assert_eq!(v.node(victim)?.times.changed, -79);
        assert_eq!(v.node(source)?.times.changed, 32);
        assert_eq!(v.node(source_dir)?.times.modified, 32);
        assert_eq!(v.node(ROOT)?.times.changed, 32);
        assert_eq!(v.inode_attr(victim)?.nlink, 0);
        assert!(payload.is_file());
        let next = v.next_ino;
        v.finish_replay()?;
        assert_eq!(v.node(victim).err().unwrap().raw_os_error(), Some(116));
        assert!(!payload.exists());
        assert_eq!(v.next_ino, next);
        Ok(())
    }
}
